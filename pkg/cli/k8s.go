package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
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
	Provider         string
	Cloud            string
	RatePerGB        float64
	EgressRatePerGB  float64
	EgressRateSet    bool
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
	auditOpts := AuditOptions{
		Provider:         opts.Provider,
		Cloud:            opts.Cloud,
		RatePerGB:        opts.RatePerGB,
		EgressRatePerGB:  opts.EgressRatePerGB,
		EgressRateSet:    opts.EgressRateSet,
		SampleDuration:   opts.Duration,
		ExportConfigPath: opts.ExportConfigPath,
		Format:           opts.Format,
		FailOnPII:        opts.FailOnPII,
	}
	if _, _, _, err := ResolvePricing(auditOpts); err != nil {
		return err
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
	agg := NewAuditAggregator(auditOpts)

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

	auditOpts.SampleDuration = elapsed.Round(time.Second)
	return finishAuditReport(report, auditOpts)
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
		if obj, err := engine.DecodeEvent([]byte(trimmed)); err == nil && obj != nil {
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
