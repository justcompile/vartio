package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

type K8sOptions struct {
	Namespace        string
	LabelSelector    string
	Kubeconfig       string
	Duration         time.Duration
	RatePerGB        float64
	ExportConfigPath string
	Format           string
	FailOnPII        bool
}

// K8s passively streams pod logs in read-only mode using the local kubeconfig
// for the configured duration (or until Ctrl+C), then renders an AuditReport.
func K8s(ctx context.Context, opts K8sOptions) error {
	if opts.Duration <= 0 {
		opts.Duration = 5 * time.Minute
	}
	if opts.RatePerGB <= 0 {
		opts.RatePerGB = defaultRatePerGB
	}

	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	if opts.Kubeconfig != "" {
		loadingRules.ExplicitPath = opts.Kubeconfig
	}
	clientCfg := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, &clientcmd.ConfigOverrides{})

	if opts.Namespace == "" {
		if ns, _, err := clientCfg.Namespace(); err == nil && ns != "" {
			opts.Namespace = ns
		} else {
			opts.Namespace = "default"
		}
	}

	restCfg, err := clientCfg.ClientConfig()
	if err != nil {
		return fmt.Errorf("load kubeconfig: %w", err)
	}

	clientset, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create kubernetes client: %w", err)
	}

	ctx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	pods, err := clientset.CoreV1().Pods(opts.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: opts.LabelSelector,
	})
	if err != nil {
		return fmt.Errorf("list pods in namespace %q: %w", opts.Namespace, err)
	}
	if len(pods.Items) == 0 {
		return fmt.Errorf("no pods found in namespace %q", opts.Namespace)
	}

	streamCtx, cancelTimeout := context.WithTimeout(ctx, opts.Duration)
	defer cancelTimeout()

	var mu sync.Mutex
	agg := NewAuditAggregator(AuditOptions{
		RatePerGB:      opts.RatePerGB,
		SampleDuration: opts.Duration,
	})

	start := time.Now()
	fmt.Fprintf(os.Stderr, "Streaming logs from %d pod(s) in namespace %q for %s (Ctrl+C to stop early)...\n",
		len(pods.Items), opts.Namespace, opts.Duration)

	var wg sync.WaitGroup
	sinceSeconds := int64(1)
	for _, pod := range pods.Items {
		if pod.Status.Phase != corev1.PodRunning {
			continue
		}
		serviceName := inferPodServiceName(pod)
		for _, container := range pod.Spec.Containers {
			wg.Add(1)
			go func(podNS, podName, containerName, svc string) {
				defer wg.Done()
				req := clientset.CoreV1().Pods(podNS).GetLogs(podName, &corev1.PodLogOptions{
					Container:    containerName,
					Follow:       true,
					SinceSeconds: &sinceSeconds,
				})
				stream, err := req.Stream(streamCtx)
				if err != nil {
					if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
						fmt.Fprintf(os.Stderr, "warning: unable to stream %s/%s: %v\n", podName, containerName, err)
					}
					return
				}
				defer stream.Close()

				reader := bufio.NewReader(stream)
				for {
					line, err := reader.ReadString('\n')
					line = strings.TrimRight(line, "\r\n")
					if line != "" {
						ev := parseK8sLogLine(line, svc)
						mu.Lock()
						agg.Add(ev)
						mu.Unlock()
					}
					if err != nil {
						if err != io.EOF && streamCtx.Err() == nil {
							fmt.Fprintf(os.Stderr, "warning: stream ended for %s/%s: %v\n", podName, containerName, err)
						}
						return
					}
				}
			}(pod.Namespace, pod.Name, container.Name, serviceName)
		}
	}

	wg.Wait()

	elapsed := time.Since(start)
	if elapsed < time.Second {
		elapsed = time.Second
	}

	mu.Lock()
	agg.opts.SampleDuration = elapsed.Round(time.Second)
	report := agg.Report()
	mu.Unlock()

	return finishAuditReport(report, AuditOptions{
		RatePerGB:        opts.RatePerGB,
		SampleDuration:   elapsed.Round(time.Second),
		ExportConfigPath: opts.ExportConfigPath,
		Format:           opts.Format,
		FailOnPII:        opts.FailOnPII,
	})
}

func inferPodServiceName(pod corev1.Pod) string {
	for _, key := range []string{"app.kubernetes.io/name", "app", "service"} {
		if v := pod.Labels[key]; v != "" {
			return v
		}
	}
	return pod.Name
}

func parseK8sLogLine(line, serviceName string) map[string]any {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && obj != nil {
			if _, ok := obj["service"]; !ok && serviceName != "" {
				obj["service"] = serviceName
			}
			return obj
		}
	}
	return map[string]any{
		"service": serviceName,
		"message": line,
	}
}
