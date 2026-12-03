package cli

import (
	"testing"
	"time"
)

func TestIsValidFinnishYTunnus(t *testing.T) {
	tests := []struct {
		candidate string
		want      bool
	}{
		{"0112038-9", true},
		{"1234567-1", true},
		{"1234567-0", false},
		{"123456-7", false},
	}

	for _, tc := range tests {
		if got := isValidFinnishYTunnus([]byte(tc.candidate)); got != tc.want {
			t.Fatalf("isValidFinnishYTunnus(%q) = %v, want %v", tc.candidate, got, tc.want)
		}
	}
}

func TestInspectLogEventNoiseAndYTunnus(t *testing.T) {
	debugEv := map[string]any{
		"service": "cache-worker",
		"level":   "DEBUG",
		"message": "Cache miss key=user_12345",
	}
	res := InspectLogEvent(debugEv)
	if res.Keep || res.NoiseReason != "debug_log" {
		t.Fatalf("expected debug_log noise, got keep=%v reason=%q", res.Keep, res.NoiseReason)
	}

	bizEv := map[string]any{
		"service": "invoicing",
		"message": "Company 0112038-9 connected from 10.20.30.40",
	}
	res = InspectLogEvent(bizEv)
	if !res.Keep {
		t.Fatal("expected invoicing event to be kept")
	}
	if res.PIICounts[PIIYTunnus] != 1 {
		t.Fatalf("expected 1 Y-tunnus detection, got %d", res.PIICounts[PIIYTunnus])
	}
	if res.PIICounts[PIIIPv4] != 1 {
		t.Fatalf("expected 1 IPv4 detection, got %d", res.PIICounts[PIIIPv4])
	}
}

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
