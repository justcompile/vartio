package cli

import (
	"testing"
	"time"
)

func TestBuildAuditReport(t *testing.T) {
	events := []map[string]any{
		{
			"service":     "edge-proxy",
			"status_code": 200,
			"message":     "GET /healthz HTTP/1.1 200 OK",
		},
		{
			"service": "edge-proxy",
			"level":   "DEBUG",
			"message": "Cache miss key=user_1",
		},
		{
			"service":   "onboarding-api",
			"client_ip": "192.168.1.45",
			"message":   "User mikko@example.fi verified with HETU 131052-308T",
		},
	}

	report := BuildAuditReport(events, AuditOptions{
		RatePerGB:      2.50,
		SampleDuration: 5 * time.Minute,
	})

	if report.TotalEvents != 3 {
		t.Fatalf("TotalEvents = %d, want 3", report.TotalEvents)
	}
	if report.BloatEvents != 2 {
		t.Fatalf("BloatEvents = %d, want 2", report.BloatEvents)
	}
	if !report.Extrapolated {
		t.Fatal("expected Extrapolated = true")
	}
	if report.PotentialSavingsEUR <= 0 || report.AnnualSavingsEUR <= 0 {
		t.Fatalf("expected positive savings, got monthly=%.4f annual=%.4f", report.PotentialSavingsEUR, report.AnnualSavingsEUR)
	}
	if len(report.TopNoisyPatterns) != 2 {
		t.Fatalf("expected 2 noisy patterns, got %d", len(report.TopNoisyPatterns))
	}
	if len(report.Findings) != 3 {
		t.Fatalf("expected 3 PII findings (ip, email, hetu), got %d (%+v)", len(report.Findings), report.Findings)
	}
}

func TestBuildAuditReportInfersDurationFromTimestamps(t *testing.T) {
	events := []map[string]any{
		{"timestamp": "2026-12-03T10:00:00Z", "service": "api", "message": "GET /healthz"},
		{"timestamp": "2026-12-03T10:05:00Z", "service": "api", "message": "ok"},
	}

	report := BuildAuditReport(events, AuditOptions{RatePerGB: 2.00})
	if !report.Extrapolated || report.SampleDuration != 5*time.Minute {
		t.Fatalf("expected inferred 5m duration, got extrapolated=%v duration=%v", report.Extrapolated, report.SampleDuration)
	}
}

func TestDrainClusteringInAuditReport(t *testing.T) {
	events := []map[string]any{
		{"service": "cache", "level": "DEBUG", "message": "Cache miss for key=user_alice in region eu-north"},
		{"service": "cache", "level": "DEBUG", "message": "Cache miss for key=user_bob in region eu-north"},
		{"service": "cache", "level": "DEBUG", "message": "Cache miss for key=user_charlie in region eu-west"},
	}

	report := BuildAuditReport(events, AuditOptions{RatePerGB: 2.50})
	if len(report.TopNoisyPatterns) != 1 {
		t.Fatalf("expected 1 clustered noisy pattern, got %d (%+v)", len(report.TopNoisyPatterns), report.TopNoisyPatterns)
	}
	if report.TopNoisyPatterns[0].Template != "Cache miss for <*> in region <*>" {
		t.Fatalf("unexpected template %q", report.TopNoisyPatterns[0].Template)
	}
}
