package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestHealthCheckAndDebugSafetyExceptions(t *testing.T) {
	rules, err := CompileRuleEngine(DefaultPolicy())
	if err != nil {
		t.Fatalf("CompileRuleEngine(DefaultPolicy): %v", err)
	}

	t.Run("drops healthy 200 OK health check", func(t *testing.T) {
		ev := map[string]any{"service": "edge", "message": "GET /healthz HTTP/1.1 200 OK"}
		res := InspectLogEvent(ev)
		if res.Keep {
			t.Fatal("expected 200 OK healthz to be flagged as bloat in audit")
		}
		ctx := BuildEvalContext(ev, res.NoiseReason)
		if !rules.ShouldDropContext(ctx) {
			t.Fatal("expected 200 OK healthz to be dropped by DefaultPolicy")
		}
	})

	t.Run("preserves 503 health check inferred from plain-text message", func(t *testing.T) {
		ev := map[string]any{"service": "edge", "message": "GET /healthz HTTP/1.1 503 Service Unavailable"}
		res := InspectLogEvent(ev)
		if !res.Keep {
			t.Fatal("expected 503 healthz NOT to be classified as droppable bloat")
		}
		ctx := BuildEvalContext(ev, "health_check")
		if rules.ShouldDropContext(ctx) {
			t.Fatal("expected 503 healthz to trigger DefaultPolicy 'unless' exception and be KEPT")
		}
	})

	t.Run("preserves slow probe (latency_ms >= 1000) and debug log with error field", func(t *testing.T) {
		slowProbe := BuildEvalContext(map[string]any{
			"service":    "edge",
			"latency_ms": 1420,
			"message":    "GET /readyz 200 OK",
		}, "health_check")
		if rules.ShouldDropContext(slowProbe) {
			t.Fatal("expected slow probe (1420ms) to be kept by latency_ms exception")
		}

		errDebug := map[string]any{
			"service": "worker",
			"level":   "DEBUG",
			"error":   "connection reset by peer",
			"message": "retrying upstream rpc",
		}
		if res := InspectLogEvent(errDebug); !res.Keep {
			t.Fatal("expected DEBUG log with non-empty error field to be kept in audit")
		}
		if rules.ShouldDropContext(BuildEvalContext(errDebug, "debug_log")) {
			t.Fatal("expected DEBUG log with error field to be kept by policy exception")
		}
	})
}

func TestCustomDSLWhenUnlessKeepAndPIIConditions(t *testing.T) {
	pol := Policy{
		Version: "1",
		DropPatterns: []DropPatternRule{
			{
				Name:   "always-keep-vip-or-canary",
				Action: "keep",
				When:   `service == "canary-api" || fields["vip"] == true`,
			},
			{
				Name:   "drop-noisy-bot-200s",
				Action: "drop",
				When:   `fields["user_agent"] startsWith "StatusCake" && status_code == 200`,
				Unless: `latency_ms > 800`,
			},
		},
		PIIRules: []PIIRedactRule{
			{
				Type:   PIIEmail,
				Action: "allow",
				When:   `env == "sandbox"`,
			},
			{
				Type:   PIIEmail,
				Action: "hash",
			},
		},
	}

	rules, err := CompileRuleEngine(pol)
	if err != nil {
		t.Fatalf("CompileRuleEngine: %v", err)
	}

	// 1. Bot 200 fast -> dropped
	botFast := BuildEvalContext(map[string]any{
		"service":     "web",
		"status_code": 200,
		"latency_ms":  45,
		"user_agent":  "StatusCake/1.0",
		"message":     "GET /pricing",
	}, "")
	if !rules.ShouldDropContext(botFast) {
		t.Fatal("expected fast StatusCake 200 log to be dropped")
	}

	// 2. Bot 200 slow -> kept via `unless: latency_ms > 800`
	botSlow := botFast
	botSlow.LatencyMs = 950
	if rules.ShouldDropContext(botSlow) {
		t.Fatal("expected slow StatusCake log to be kept via unless exception")
	}

	// 3. Canary service -> kept via earlier `action: keep` rule even if user_agent is StatusCake
	canary := BuildEvalContext(map[string]any{
		"service":     "canary-api",
		"status_code": 200,
		"latency_ms":  10,
		"user_agent":  "StatusCake/1.0",
	}, "")
	if rules.ShouldDropContext(canary) {
		t.Fatal("expected canary-api event to be preserved by preceding 'keep' rule")
	}

	// 4. Conditional PII rule (`env == "sandbox"` -> allow, `"prod"` -> hash)
	if got := rules.ActionForPIIContext(EvalContext{Service: "billing", Env: "sandbox"}, PIIEmail); got != "allow" {
		t.Fatalf("expected sandbox email action 'allow', got %q", got)
	}
	if got := rules.ActionForPIIContext(EvalContext{Service: "billing", Env: "prod"}, PIIEmail); got != "hash" {
		t.Fatalf("expected prod email action 'hash', got %q", got)
	}
}

func TestTraceAwareDeterministicSampling(t *testing.T) {
	rules, err := CompileRuleEngine(Policy{
		Version: "1",
		DropPatterns: []DropPatternRule{
			{
				Name:       "sample-debug-25pct",
				Class:      "debug_log",
				Action:     "sample",
				SampleRate: 0.25,
				Unless:     `error != ""`,
			},
		},
	})
	if err != nil {
		t.Fatalf("CompileRuleEngine: %v", err)
	}

	// 1. All log events sharing a TraceID must receive the exact same decision
	for i := 0; i < 50; i++ {
		tid := fmt.Sprintf("4bf92f3577b34da6a3ce929d0e0e%04x", i)
		firstDrop := rules.ShouldDropContext(EvalContext{Class: "debug_log", TraceID: tid, Message: "step 1"})
		for step := 2; step <= 5; step++ {
			got := rules.ShouldDropContext(EvalContext{Class: "debug_log", TraceID: tid, Message: fmt.Sprintf("step %d", step)})
			if got != firstDrop {
				t.Fatalf("trace %s had inconsistent sample decision on step %d", tid, step)
			}
		}
	}

	// 2. Across 2,000 distinct traces, kept rate should be ~25% (within [20%, 30%])
	kept := 0
	const total = 2000
	for i := 0; i < total; i++ {
		tid := fmt.Sprintf("trace-%06d", i)
		if !rules.ShouldDropContext(EvalContext{Class: "debug_log", TraceID: tid}) {
			kept++
		}
	}
	if kept < 400 || kept > 600 {
		t.Fatalf("expected ~500 kept traces at 25%% sample_rate, got %d/%d", kept, total)
	}
}

func TestCompileRuleEngineRejectsInvalidExpressions(t *testing.T) {
	_, err := CompileRuleEngine(Policy{
		Version: "1",
		DropPatterns: []DropPatternRule{
			{Class: "health_check", Action: "drop", Unless: `status_code >= "not_a_number"`},
		},
	})
	if err == nil {
		t.Fatal("expected type error when comparing int status_code to string")
	}

	_, err = CompileRuleEngine(Policy{
		Version: "1",
		DropPatterns: []DropPatternRule{
			{Class: "debug_log", Action: "sample", SampleRate: 1.5},
		},
	})
	if err == nil {
		t.Fatal("expected error for out-of-range sample_rate 1.5")
	}
}

func BenchmarkRuleEngineWithUnlessExpr(b *testing.B) {
	rules, err := CompileRuleEngine(DefaultPolicy())
	if err != nil {
		b.Fatal(err)
	}
	ctx := EvalContext{
		Service:    "edge-ingress",
		Level:      "INFO",
		Class:      "health_check",
		StatusCode: 200,
		LatencyMs:  2,
		Message:    "GET /healthz HTTP/1.1 200 OK",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rules.ShouldDropContext(ctx)
	}
}

func TestPolicyTyposAreRejected(t *testing.T) {
	cases := map[string]string{
		"misspelled unless":  "drop_patterns:\n  - class: health_check\n    action: drop\n    unles: 'status_code >= 400'\n",
		"misspelled section": "pii_rule:\n  - type: email\n    action: hash\n",
		"unknown class":      "drop_patterns:\n  - class: healthcheck\n    action: drop\n",
		"unknown PII type":   "pii_rules:\n  - type: emial\n    action: redact\n",
		"missing PII action": "pii_rules:\n  - type: email\n",
		"empty file":         "",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policy.yaml")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			pol, err := LoadPolicy(path)
			if err == nil {
				_, err = CompileRuleEngine(pol)
			}
			if err == nil {
				t.Fatalf("expected policy to be rejected:\n%s", body)
			}
		})
	}
}

func TestDefaultPolicySurvivesStrictRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := SavePolicy(path, DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	pol, err := LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompileRuleEngine(pol); err != nil {
		t.Fatal(err)
	}
}

func TestOTLPLevel(t *testing.T) {
	cases := []struct {
		text   string
		number int32
		want   string
	}{
		{"", 0, ""},
		{"", 1, "TRACE"},
		{"", 8, "DEBUG"},
		{"", 9, "INFO"},
		{"", 16, "WARN"},
		{"", 17, "ERROR"},
		{"", 24, "FATAL"},
		{" error ", 0, "ERROR"},
		{"notice", 10, "NOTICE"},
		{"SEVERE", 18, "ERROR"},
		{"info", 17, "ERROR"},
		{"CRITICAL", 21, "CRITICAL"},
	}
	for _, c := range cases {
		if got := OTLPLevel(c.text, c.number); got != c.want {
			t.Errorf("OTLPLevel(%q, %d) = %q, want %q", c.text, c.number, got, c.want)
		}
	}
}

func TestOnlyRealProbePathsAreNoise(t *testing.T) {
	probes := []string{
		"GET /healthz 200", "GET /healthz", "GET /readyz/etcd 200", "GET /api/livez?verbose 200", `"GET /healthz" 200`,
		"GET /ready 200", "GET /ready", "GET /ready/ HTTP/1.1", "GET /ready?full=1 200", "path=/ready status=200",
		"GET http://10.0.0.1:8080/ready 200", "probe svc:8080/ready ok", `"/ready"`, "checked /ready.",
		`INFO:     10.1.2.3:5000 - "GET /health HTTP/1.1" 200 OK`, "GET /health", "GET /health/ 200", "GET /health?full=1 200",
		"GET /health/live 200", "GET /health/readiness 200", "GET /actuator/health 200", "GET /actuator/health/liveness 200",
		"GET /api/health 200", "GET /api/v1/health 200", "GET http://10.0.0.1:8080/health 200",
	}
	business := []string{
		"POST /orders/ready-for-pickup 200 order shipped", "GET /orders/ready 200", "GET /ready-for-pickup 200",
		"GET /ready/123 200", "GET /ready_orders 200", "GET /readyish 200", "GET /ready.html 200",
		"GET https://shop.fi/orders/ready 200", "GET /healthz-dashboard 200", "GET /livezone 200",
		"GET /products/health 200", "GET /health/insurance 200", "GET /health-tips 200", "GET /healthy 200",
		"GET https://shop.fi/category/health 200", "GET /health.html 200",
	}
	check := func(msg string, wantNoise bool) {
		t.Helper()
		if got := AuditLogEvent(map[string]any{"message": msg}).NoiseReason == "health_check"; got != wantNoise {
			t.Errorf("audit: %q noise=%v, want %v", msg, got, wantNoise)
		}
		_, reason, _ := ScrubText(msg, func(PIIType) string { return "redact" })
		if got := reason == "health_check"; got != wantNoise {
			t.Errorf("proxy: %q noise=%v, want %v", msg, got, wantNoise)
		}
	}
	for _, msg := range probes {
		check(msg, true)
	}
	for _, msg := range business {
		check(msg, false)
	}
}
