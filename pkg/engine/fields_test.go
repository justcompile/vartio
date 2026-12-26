package engine

import (
	"strings"
	"testing"
)

func TestExtractService(t *testing.T) {
	for _, c := range []struct{ json, want string }{
		{`{"service":"api","kubernetes.container_name":"c"}`, "api"},
		{`{"service":{"name":"ecs"}}`, "ecs"},
		{`{"service.name":"otel"}`, "otel"},
		{`{"service":"","container":"loki"}`, "loki"},
		{`{"kubernetes.pod_labels.app.kubernetes.io/name":"label","kubernetes.container_name":"main"}`, "label"},
		{`{"kubernetes":{"labels":{"app.kubernetes.io/name":"fluentbit"},"container_name":"main"}}`, "fluentbit"},
		{`{"kubernetes":{"labels":{"app_kubernetes_io/name":"filebeat"},"container":{"name":"main"}}}`, "filebeat"},
		{`{"kubernetes":{"container":{"name":"main"}}}`, "main"},
		{`{"kube_app_name":"datadog","container_name":"main"}`, "datadog"},
		{`{"k8s.container.name":"main"}`, "main"},
		{`{"SYSLOG_IDENTIFIER":"sshd"}`, "sshd"},
		{`{"kubernetes":"x","service":5}`, "unknown"},
		{`{"message":"x"}`, "unknown"},
	} {
		ev, err := DecodeEvent([]byte(c.json))
		if err != nil {
			t.Fatal(err)
		}
		if got := ExtractService(ev); got != c.want {
			t.Errorf("%s: service %q, want %q", c.json, got, c.want)
		}
	}
}

func TestVictoriaLogsMessage(t *testing.T) {
	ev := map[string]any{"_msg": "GET /healthz HTTP/1.1 200 OK", "_time": "2026-01-02T10:00:00Z", "container": "edge"}
	if res := AuditLogEvent(ev); res.Keep || res.Service != "edge" || !strings.HasPrefix(res.Template, "GET /healthz") {
		t.Errorf("audit: %+v", res)
	}
	ev["_msg"] = "GET /healthz HTTP/1.1 503 Service Unavailable"
	if !AuditLogEvent(ev).Keep {
		t.Error("audit: failing probe reported as noise")
	}

	// The audit and the proxy must pick the same text when there's more than one candidate
	ev["message"] = "other"
	for range 20 {
		if ctx := BuildEvalContext(ev, ""); ctx.Message != ev["_msg"] || ctx.StatusCode != 503 || ctx.Service != "edge" {
			t.Fatalf("proxy: %+v", ctx)
		}
	}
}

func TestStatusFieldHoldingALevel(t *testing.T) {
	big := strings.Repeat("x", OversizedPayloadBytes+1)
	rules := NewRuleEngine(DefaultPolicy())
	for _, c := range []struct {
		status any
		keep   bool
	}{
		{"error", true}, {"critical", true}, {"emergency", true},
		{"info", false}, {"ok", false}, {"200", false}, {"50", false}, {float64(200), false}, {nil, false},
		{"503", true},
	} {
		ev := map[string]any{"status": c.status, "message": big}
		if got := AuditLogEvent(ev).Keep; got != c.keep {
			t.Errorf("audit: status %v keep=%v, want %v", c.status, got, c.keep)
		}
		if got := !rules.ShouldDropContext(BuildEvalContext(ev, "oversized_payload")); got != c.keep {
			t.Errorf("proxy: status %v keep=%v, want %v", c.status, got, c.keep)
		}
	}
}

func TestDropExportMetadata(t *testing.T) {
	ev := map[string]any{"_msg": "x", "_stream": "{}", "_stream_id": "0"}
	if DropExportMetadata(ev); len(ev) != 1 {
		t.Errorf("left %v", ev)
	}
	ev = map[string]any{"_msg": "x", "_stream": "mine"}
	if DropExportMetadata(ev); len(ev) != 2 {
		t.Error("removed a field that isn't VictoriaLogs' own")
	}
}
