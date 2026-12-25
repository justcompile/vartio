package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"go.yaml.in/yaml/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func getFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("get free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestTapLifecycleIntegration(t *testing.T) {
	httpPort := getFreePort(t)
	grpcPort := getFreePort(t)
	policyPath := filepath.Join(t.TempDir(), "tap-policy.yaml")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- Tap(ctx, TapOptions{
			Port:             httpPort,
			GRPCPort:         grpcPort,
			Duration:         10 * time.Second,
			RatePerGB:        2.50,
			ExportConfigPath: policyPath,
			FailOnPII:        true,
		})
	}()

	endpoint := fmt.Sprintf("http://127.0.0.1:%d/v1/logs", httpPort)

	// 1. Send OTLP/HTTP Protobuf batch
	pbReq := &collectorlogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{
			{
				Resource: &resourcepb.Resource{
					Attributes: []*commonpb.KeyValue{
						{Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "checkout"}}},
					},
				},
				ScopeLogs: []*logspb.ScopeLogs{
					{
						LogRecords: []*logspb.LogRecord{
							{
								SeverityText: "INFO",
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "GET /healthz 200 OK"}},
							},
							{
								SeverityText: "INFO",
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "User mikko@example.fi paid"}},
							},
						},
					},
				},
			},
		},
	}
	pbBytes, err := proto.Marshal(pbReq)
	if err != nil {
		t.Fatal(err)
	}

	var resp *http.Response
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(pbBytes))
		req.Header.Set("Content-Type", "application/x-protobuf")
		resp, err = http.DefaultClient.Do(req)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed to POST to tap server: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	// 2. Send OTLP/gRPC batch to 127.0.0.1:<grpcPort>
	conn, err := grpc.NewClient(
		fmt.Sprintf("127.0.0.1:%d", grpcPort),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("create gRPC client: %v", err)
	}
	defer conn.Close()

	grpcClient := collectorlogspb.NewLogsServiceClient(conn)
	grpcReq := &collectorlogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{
			{
				Resource: &resourcepb.Resource{
					Attributes: []*commonpb.KeyValue{
						{Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "payments-grpc"}}},
					},
				},
				ScopeLogs: []*logspb.ScopeLogs{
					{
						LogRecords: []*logspb.LogRecord{
							{
								SeverityText: "INFO",
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "Transfer to FI2112345600000785"}},
							},
						},
					},
				},
			},
		},
	}
	if _, err := grpcClient.Export(ctx, grpcReq); err != nil {
		t.Fatalf("gRPC Export failed: %v", err)
	}

	// Cancel context to trigger graceful shutdown & report/policy generation
	cancel()

	select {
	case err := <-errCh:
		// One finding from the HTTP batch and one from the gRPC batch.
		if !errors.Is(err, ErrPIIDetected) || !strings.Contains(err.Error(), "2 finding group(s)") {
			t.Fatalf("expected Tap to report 2 PII finding groups, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Tap did not shut down within 5s")
	}

	rawPolicy, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read exported policy: %v", err)
	}
	var policy GatewayPolicy
	if err := yaml.Unmarshal(rawPolicy, &policy); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	if len(policy.DropPatterns) != 1 || len(policy.PIIRules) != len(engine.AllPIITypes()) {
		t.Fatalf("unexpected exported tap policy (want 1 drop rule + a PII rule per type): %+v", policy)
	}
}

func TestK8sMockAPIIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/staging/pods":
			podList := corev1.PodList{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"},
				Items: []corev1.Pod{
					{
						ObjectMeta: metav1.ObjectMeta{
							Name:      "checkout-api-0",
							Namespace: "staging",
							Labels:    map[string]string{"app.kubernetes.io/name": "checkout-api"},
						},
						Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "web"}}},
						Status: corev1.PodStatus{Phase: corev1.PodRunning},
					},
					{
						ObjectMeta: metav1.ObjectMeta{
							Name:      "completed-job-1",
							Namespace: "staging",
						},
						Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "job"}}},
						Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(podList)

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/staging/pods/checkout-api-0/log":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintln(w, "GET /healthz 200 OK")
			_, _ = fmt.Fprintln(w, `{"level":"DEBUG","message":"cache miss"}`)
			_, _ = fmt.Fprintln(w, "User mikko@example.fi paid via FI2112345600000785")

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	kubeconfigPath := filepath.Join(dir, "kubeconfig")
	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: mock
  cluster:
    server: %s
contexts:
- name: mock
  context:
    cluster: mock
    user: mock
    namespace: staging
current-context: mock
users:
- name: mock
  user:
    token: test-token
`, srv.URL)
	if err := os.WriteFile(kubeconfigPath, []byte(kubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}

	policyPath := filepath.Join(dir, "k8s-policy.yaml")
	err := K8s(context.Background(), K8sOptions{
		Namespace:        "staging",
		Kubeconfig:       kubeconfigPath,
		Duration:         2 * time.Second,
		RatePerGB:        2.50,
		ExportConfigPath: policyPath,
		FailOnPII:        true,
	})
	if !errors.Is(err, ErrPIIDetected) || !strings.Contains(err.Error(), "2 finding group(s)") {
		t.Fatalf("expected K8s to report 2 PII finding groups, got: %v", err)
	}

	rawPolicy, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read exported policy: %v", err)
	}
	content := string(rawPolicy)
	if !strings.Contains(content, "health_check") || !strings.Contains(content, "debug_log") {
		t.Fatalf("expected health_check and debug_log drop rules in policy:\n%s", content)
	}
	if !strings.Contains(content, "type: iban") || !strings.Contains(content, "type: email") {
		t.Fatalf("expected iban and email PII rules in policy:\n%s", content)
	}
}
