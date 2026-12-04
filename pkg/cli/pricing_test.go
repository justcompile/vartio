package cli

import (
	"testing"
	"time"
)

func TestResolvePricingPresetsAndOverrides(t *testing.T) {
	t.Run("preset datadog includes vendor rate and cloud egress", func(t *testing.T) {
		rate, egress, label, err := ResolvePricing(AuditOptions{Provider: "datadog"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rate != 2.50 || egress != 0.09 || label != "Datadog (EU)" {
			t.Fatalf("got rate=%.2f egress=%.2f label=%q", rate, egress, label)
		}
	})

	t.Run("preset cloudwatch has zero intra-region egress", func(t *testing.T) {
		rate, egress, label, err := ResolvePricing(AuditOptions{Provider: "aws"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rate != 0.57 || egress != 0 || label != "AWS CloudWatch (EU)" {
			t.Fatalf("got rate=%.2f egress=%.2f label=%q", rate, egress, label)
		}
	})

	t.Run("explicit rate and egress override preset", func(t *testing.T) {
		rate, egress, label, err := ResolvePricing(AuditOptions{
			Provider:        "newrelic",
			RatePerGB:       0.42,
			EgressRatePerGB: 0,
			EgressRateSet:   true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rate != 0.42 || egress != 0 || label != "New Relic (EU)" {
			t.Fatalf("got rate=%.2f egress=%.2f label=%q", rate, egress, label)
		}
	})

	t.Run("unknown provider returns error", func(t *testing.T) {
		if _, _, _, err := ResolvePricing(AuditOptions{Provider: "nonexistent"}); err == nil {
			t.Fatal("expected error for unknown provider")
		}
	})

	t.Run("cloud preset composes with provider preset", func(t *testing.T) {
		rate, egress, label, err := ResolvePricing(AuditOptions{
			Provider: "datadog",
			Cloud:    "aws-nat",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rate != 2.50 || egress != 0.13 || label != "Datadog (EU) + AWS NAT Gateway + Egress" {
			t.Fatalf("got rate=%.2f egress=%.3f label=%q", rate, egress, label)
		}
	})

	t.Run("audit report combines and breaks down vendor and egress savings", func(t *testing.T) {
		events := []map[string]any{
			{"service": "edge", "message": "GET /healthz 200 OK"},
		}
		repWithoutEgress := BuildAuditReport(events, AuditOptions{
			RatePerGB:      2.50,
			SampleDuration: 5 * time.Minute,
		})
		repWithDatadog := BuildAuditReport(events, AuditOptions{
			Provider:       "datadog", // 2.50 + 0.09 egress
			SampleDuration: 5 * time.Minute,
		})
		if repWithDatadog.MonthlyEgressEUR <= 0 || repWithDatadog.EgressSavingsEUR <= 0 {
			t.Fatalf("expected positive egress spend/savings, got spend=%f savings=%f",
				repWithDatadog.MonthlyEgressEUR, repWithDatadog.EgressSavingsEUR)
		}
		if repWithDatadog.PotentialSavingsEUR <= repWithoutEgress.PotentialSavingsEUR {
			t.Fatalf("expected Datadog preset savings (%f) > vendor-only savings (%f)",
				repWithDatadog.PotentialSavingsEUR, repWithoutEgress.PotentialSavingsEUR)
		}
	})
}
