package engine

import (
	"strings"
	"testing"
)

func TestInferErrorLevel(t *testing.T) {
	for msg, want := range map[string]string{
		"2026-01-02 10:00:00.123 ERROR 1 --- [app] [consumer-1] com.x.Y : failed": "ERROR",
		"[ERROR] disk full":                                   "ERROR",
		"ERROR: disk full":                                    "ERROR",
		"SEVERE: disk full":                                   "ERROR",
		"<CRITICAL> disk full":                                "CRITICAL",
		"FATAL":                                               "FATAL",
		"ts=1 level=error msg=x":                              "ERROR",
		`{"message":"x","levelname":"ERROR"}`:                 "ERROR",
		`{\"message\":\"x\",\"level\":\"fatal\"}`:             "FATAL",
		`{"level":50,"msg":"x"}`:                              "ERROR",
		`{"msg":"INFO x","severity":"critical"}`:              "CRITICAL",
		"E0102 10:00:00.000000 1 x.go:1] failed":              "ERROR",
		"panic: runtime error":                                "ERROR",
		"Traceback (most recent call last):\n  File":          "ERROR",
		"java.lang.NullPointerException\n\tat com.x.Y(Y:1)":   "ERROR",
		"INFO retrying after ERROR":                           "",
		"DEBUG x":                                             "",
		"level=info msg=ok":                                   "",
		"no errors found":                                     "",
		"GET /healthz 200 OK":                                 "",
		"ERRORS_TOTAL 5":                                      "",
		`{"level":500}`:                                       "",
		strings.Repeat("x ", levelWordWindow) + "ERROR later": "",
		"": "",
	} {
		if got := inferErrorLevel(msg); got != want {
			t.Errorf("inferErrorLevel(%.60q) = %q, want %q", msg, got, want)
		}
	}
}

// The audit and the proxy must agree that an event is an error, however the event says so.
func TestErrorsAreNeverNoise(t *testing.T) {
	big := strings.Repeat("x", OversizedPayloadBytes+1)
	rules := NewRuleEngine(DefaultPolicy())
	for name, c := range map[string]struct {
		event map[string]any
		class string
		keep  bool
	}{
		"plain text error":  {map[string]any{"message": "2026-01-02 10:00:00 ERROR 1 --- [app] " + big}, "oversized_payload", true},
		"JSON text error":   {map[string]any{"message": `{"message":"` + big + `","level":"error"}`}, "oversized_payload", true},
		"levelname field":   {map[string]any{"levelname": "ERROR", "message": big}, "oversized_payload", true},
		"severe field":      {map[string]any{"level": "SEVERE", "message": big}, "oversized_payload", true},
		"numeric field":     {map[string]any{"level": float64(50), "message": big}, "oversized_payload", true},
		"two level fields":  {map[string]any{"level": "info", "severity": "error", "message": big}, "oversized_payload", true},
		"plain text info":   {map[string]any{"message": "2026-01-02 10:00:00 INFO 1 --- [app] " + big}, "oversized_payload", false},
		"info field":        {map[string]any{"level": "INFO", "message": "ERROR " + big}, "oversized_payload", false},
		"failing probe":     {map[string]any{"message": `10.1.2.3 - "GET /health HTTP/1.1" 503 Service Unavailable`}, "health_check", true},
		"failing HTTP/2":    {map[string]any{"message": `"GET /health HTTP/2" 503`}, "health_check", true},
		"failing JSON":      {map[string]any{"message": `{"path":"/health","status":503}`}, "health_check", true},
		"failing key=value": {map[string]any{"message": "path=/health status=503"}, "health_check", true},
		"probe error":       {map[string]any{"message": "ERROR probe /health failed: connection refused"}, "health_check", true},
		"healthy probe":     {map[string]any{"message": `INFO: 10.1.2.3:5 - "GET /health HTTP/1.1" 200 OK`}, "health_check", false},
		"healthy JSON":      {map[string]any{"message": `{"path":"/health","status":200}`}, "health_check", false},
	} {
		if got := AuditLogEvent(c.event).Keep; got != c.keep {
			t.Errorf("%s: audit keep=%v, want %v", name, got, c.keep)
		}
		if got := !rules.ShouldDropContext(BuildEvalContext(c.event, c.class)); got != c.keep {
			t.Errorf("%s: proxy keep=%v, want %v", name, got, c.keep)
		}
	}
}
