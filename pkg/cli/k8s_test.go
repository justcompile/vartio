package cli

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestInferPodServiceName(t *testing.T) {
	podWithLabel := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "payments-7d9f8b-abcde",
			Labels: map[string]string{"app.kubernetes.io/name": "payments"},
		},
	}
	if got := inferPodServiceName(podWithLabel); got != "payments" {
		t.Fatalf("expected 'payments', got %q", got)
	}

	podWithoutLabel := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-123"},
	}
	if got := inferPodServiceName(podWithoutLabel); got != "worker-123" {
		t.Fatalf("expected 'worker-123', got %q", got)
	}
}

func TestParseK8sLogLine(t *testing.T) {
	jsonEv := parseK8sLogLine(`{"level":"DEBUG","message":"Cache miss"}`, "orders")
	if jsonEv["service"] != "orders" || jsonEv["level"] != "DEBUG" {
		t.Fatalf("unexpected parsed JSON log line: %+v", jsonEv)
	}

	plainEv := parseK8sLogLine(`GET /healthz 200 OK`, "ingress")
	if plainEv["service"] != "ingress" || plainEv["message"] != "GET /healthz 200 OK" {
		t.Fatalf("unexpected parsed plain log line: %+v", plainEv)
	}
}
