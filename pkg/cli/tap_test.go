package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestTapHandlerOTLPAndNDJSON(t *testing.T) {
	var mu sync.Mutex
	agg := NewAuditAggregator(AuditOptions{
		RatePerGB:      2.50,
		SampleDuration: 5 * time.Minute,
	})
	handler := newTapHandler(&mu, agg)

	t.Run("OTLP JSON /v1/logs", func(t *testing.T) {
		otlpBody := `{
			"resourceLogs": [{
				"resource": {
					"attributes": [
						{"key": "service.name", "value": {"stringValue": "checkout-api"}}
					]
				},
				"scopeLogs": [{
					"logRecords": [
						{
							"severityText": "INFO",
							"body": {"stringValue": "User mikko@example.fi verified HETU 131052-308T"},
							"attributes": [{"key": "client_ip", "value": {"stringValue": "10.0.0.1"}}]
						},
						{
							"severityText": "DEBUG",
							"body": {"stringValue": "Cache miss key=abc"}
						}
					]
				}]
			}]
		}`

		req := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewBufferString(otlpBody))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("NDJSON fallback", func(t *testing.T) {
		ndjson := "{\"service\":\"edge\",\"message\":\"GET /healthz 200 OK\"}\n{\"service\":\"auth\",\"message\":\"ok\"}\n"
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(ndjson))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
	})

	mu.Lock()
	report := agg.Report()
	mu.Unlock()

	if report.TotalEvents != 4 {
		t.Fatalf("expected 4 total events, got %d", report.TotalEvents)
	}
	if report.BloatEvents != 2 {
		t.Fatalf("expected 2 bloat events (DEBUG + /healthz), got %d", report.BloatEvents)
	}
	if len(report.Findings) != 3 {
		t.Fatalf("expected 3 PII findings (email, hetu, client_ip), got %d (%+v)", len(report.Findings), report.Findings)
	}
}
