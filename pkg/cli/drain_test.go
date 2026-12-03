package cli

import "testing"

func TestDrainTreeClustersDynamicTokens(t *testing.T) {
	events := []map[string]any{
		{"service": "cache", "level": "DEBUG", "message": "Cache miss for key=user_alice in region eu-north"},
		{"service": "cache", "level": "DEBUG", "message": "Cache miss for key=user_bob in region eu-north"},
		{"service": "cache", "level": "DEBUG", "message": "Cache miss for key=user_charlie in region eu-west"},
	}

	report := BuildAuditReport(events, AuditOptions{RatePerGB: 2.50})
	if len(report.TopNoisyPatterns) != 1 {
		t.Fatalf("expected 3 debug messages to cluster into 1 Drain pattern, got %d (%+v)",
			len(report.TopNoisyPatterns), report.TopNoisyPatterns)
	}

	got := report.TopNoisyPatterns[0]
	wantTemplate := "Cache miss for <*> in region <*>"
	if got.Template != wantTemplate {
		t.Fatalf("Template = %q, want %q", got.Template, wantTemplate)
	}
	if got.Count != 3 {
		t.Fatalf("Count = %d, want 3", got.Count)
	}
}
