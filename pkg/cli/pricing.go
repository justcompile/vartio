package cli

import (
	"fmt"
	"strings"
)

// VendorProfile defines default EU per-GB observability and cloud egress rates in EUR.
type VendorProfile struct {
	ID          string
	DisplayName string
	RatePerGB   float64 // Blended vendor ingestion + indexing/storage rate (EUR/GB)
	EgressPerGB float64 // Typical cloud internet/NAT egress rate to external SaaS (EUR/GB)
	Notes       string
}

// CloudEgressProfile defines typical EU cloud network egress rates in EUR/GB.
type CloudEgressProfile struct {
	ID          string
	DisplayName string
	EgressPerGB float64
	Notes       string
}

var vendorProfiles = map[string]VendorProfile{
	"datadog": {
		ID:          "datadog",
		DisplayName: "Datadog (EU)",
		RatePerGB:   2.50,
		EgressPerGB: 0.09,
		Notes:       "Blended ingest + 15d standard indexing + cloud egress",
	},
	"splunk": {
		ID:          "splunk",
		DisplayName: "Splunk Cloud",
		RatePerGB:   3.00,
		EgressPerGB: 0.09,
		Notes:       "Typical workload/ingest tier + cloud egress",
	},
	"dynatrace": {
		ID:          "dynatrace",
		DisplayName: "Dynatrace Grail",
		RatePerGB:   1.85,
		EgressPerGB: 0.09,
		Notes:       "Log Management & Analytics ingest + retention + cloud egress",
	},
	"elastic": {
		ID:          "elastic",
		DisplayName: "Elastic Cloud",
		RatePerGB:   1.10,
		EgressPerGB: 0.09,
		Notes:       "Managed hot/warm storage equivalent + cloud egress",
	},
	"cloudwatch": {
		ID:          "cloudwatch",
		DisplayName: "AWS CloudWatch (EU)",
		RatePerGB:   0.57,
		EgressPerGB: 0.00,
		Notes:       "Standard log ingestion in eu-north-1 / eu-central-1 (intra-region, €0 egress)",
	},
	"grafana": {
		ID:          "grafana",
		DisplayName: "Grafana Cloud Logs",
		RatePerGB:   0.50,
		EgressPerGB: 0.09,
		Notes:       "Grafana Cloud Loki ingestion + cloud egress",
	},
	"newrelic": {
		ID:          "newrelic",
		DisplayName: "New Relic (EU)",
		RatePerGB:   0.35,
		EgressPerGB: 0.09,
		Notes:       "Standard data ingest (~$0.35/GB) + cloud egress",
	},
}

var cloudEgressProfiles = map[string]CloudEgressProfile{
	"aws": {
		ID:          "aws",
		DisplayName: "AWS Internet Egress",
		EgressPerGB: 0.085,
		Notes:       "Standard AWS EU internet data transfer out (~$0.09/GB)",
	},
	"aws-nat": {
		ID:          "aws-nat",
		DisplayName: "AWS NAT Gateway + Egress",
		EgressPerGB: 0.13,
		Notes:       "Private subnet via AWS NAT Gateway ($0.045/GB) + internet egress ($0.09/GB)",
	},
	"gcp": {
		ID:          "gcp",
		DisplayName: "GCP Internet Egress",
		EgressPerGB: 0.11,
		Notes:       "Google Cloud EU internet egress (~$0.12/GB)",
	},
	"azure": {
		ID:          "azure",
		DisplayName: "Azure Internet Egress",
		EgressPerGB: 0.08,
		Notes:       "Azure EU internet data transfer out (~$0.087/GB)",
	},
	"none": {
		ID:          "none",
		DisplayName: "Zero Egress (PrivateLink / Same-VPC)",
		EgressPerGB: 0.00,
		Notes:       "Intra-VPC, PrivateLink, or self-hosted collector with no internet egress fee",
	},
}

// SupportedProvidersList returns a stable comma-separated list of preset vendor names for CLI help/errors.
func SupportedProvidersList() string {
	return "datadog, splunk, dynatrace, elastic, cloudwatch, grafana, newrelic"
}

// SupportedCloudsList returns a stable comma-separated list of preset cloud egress profiles.
func SupportedCloudsList() string {
	return "aws, aws-nat, gcp, azure, none"
}

// LookupVendorProfile resolves a preset vendor profile by name (case-insensitive).
func LookupVendorProfile(name string) (VendorProfile, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return VendorProfile{
			ID:          "custom",
			DisplayName: "Custom",
			RatePerGB:   defaultRatePerGB,
			EgressPerGB: 0,
		}, nil
	}
	switch key {
	case "aws", "cw":
		key = "cloudwatch"
	case "nr", "new-relic":
		key = "newrelic"
	case "dd":
		key = "datadog"
	case "loki", "grafana-cloud":
		key = "grafana"
	}

	p, ok := vendorProfiles[key]
	if !ok {
		return VendorProfile{}, fmt.Errorf("unknown --provider %q (supported: %s)", name, SupportedProvidersList())
	}
	return p, nil
}

// LookupCloudEgressProfile resolves a preset cloud egress profile by name (case-insensitive).
func LookupCloudEgressProfile(name string) (CloudEgressProfile, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	switch key {
	case "privatelink", "private", "local", "self-hosted":
		key = "none"
	case "nat", "aws_nat":
		key = "aws-nat"
	}
	c, ok := cloudEgressProfiles[key]
	if !ok {
		return CloudEgressProfile{}, fmt.Errorf("unknown --cloud %q (supported: %s)", name, SupportedCloudsList())
	}
	return c, nil
}

// ResolvePricing computes the effective vendor rate, egress rate, and display label from AuditOptions.
// Precedence:
//   - Rate:   default (2.50) -> --provider preset -> explicit --rate (> 0)
//   - Egress: default (0.00) -> --provider preset -> --cloud preset -> explicit --egress-rate
func ResolvePricing(opts AuditOptions) (rate float64, egressRate float64, providerLabel string, err error) {
	rate = defaultRatePerGB
	var labels []string

	if strings.TrimSpace(opts.Provider) != "" {
		prof, err := LookupVendorProfile(opts.Provider)
		if err != nil {
			return 0, 0, "", err
		}
		rate = prof.RatePerGB
		egressRate = prof.EgressPerGB
		labels = append(labels, prof.DisplayName)
	}

	if opts.RatePerGB > 0 {
		rate = opts.RatePerGB
	}

	if strings.TrimSpace(opts.Cloud) != "" {
		cloudProf, err := LookupCloudEgressProfile(opts.Cloud)
		if err != nil {
			return 0, 0, "", err
		}
		egressRate = cloudProf.EgressPerGB
		labels = append(labels, cloudProf.DisplayName)
	}

	if opts.EgressRateSet {
		egressRate = opts.EgressRatePerGB
	} else if opts.EgressRatePerGB > 0 {
		egressRate = opts.EgressRatePerGB
	}

	if egressRate < 0 {
		return 0, 0, "", fmt.Errorf("--egress-rate cannot be negative (got %.4f)", egressRate)
	}

	return rate, egressRate, strings.Join(labels, " + "), nil
}
