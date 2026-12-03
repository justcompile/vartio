package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ErrPIIDetected is returned when --fail-on-pii is enabled and at least one PII/secret finding is detected.
var ErrPIIDetected = errors.New("unmasked PII or secrets detected in logs")

type GatewayPolicy struct {
	Version      string            `yaml:"version"`
	DropPatterns []DropPatternRule `yaml:"drop_patterns,omitempty"`
	PIIRules     []PIIRedactRule   `yaml:"pii_rules,omitempty"`
}

type DropPatternRule struct {
	Template string `yaml:"template"`
	Class    string `yaml:"class"`
	Action   string `yaml:"action"`
}

type PIIRedactRule struct {
	Type     PIIType  `yaml:"type"`
	Action   string   `yaml:"action"`
	Services []string `yaml:"services,omitempty"`
}

// ExportGatewayConfig writes a YAML policy file based on the audit findings.
func ExportGatewayConfig(path string, report AuditReport) error {
	policy := GatewayPolicy{
		Version: "1",
	}

	for _, p := range report.TopNoisyPatterns {
		if !p.IsNoise {
			continue
		}
		class := p.NoiseReason
		if class == "" {
			class = "noise"
		}
		policy.DropPatterns = append(policy.DropPatterns, DropPatternRule{
			Template: p.Template,
			Class:    class,
			Action:   "drop",
		})
	}

	servicesByType := make(map[PIIType][]string)
	var typeOrder []PIIType
	for _, f := range report.Findings {
		if _, exists := servicesByType[f.Type]; !exists {
			typeOrder = append(typeOrder, f.Type)
		}
		servicesByType[f.Type] = append(servicesByType[f.Type], f.Service)
	}

	for _, t := range typeOrder {
		action := "hash"
		if t == PIIHetu || t == PIIYTunnus || t == PIIJWT || t == PIIIBAN || t == PIICreditCard {
			action = "redact"
		}
		policy.PIIRules = append(policy.PIIRules, PIIRedactRule{
			Type:     t,
			Action:   action,
			Services: servicesByType[t],
		})
	}

	data, err := yaml.Marshal(&policy)
	if err != nil {
		return fmt.Errorf("marshal policy YAML: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write policy file %q: %w", path, err)
	}
	return nil
}

func finishAuditReport(report AuditReport, opts AuditOptions) error {
	switch strings.ToLower(strings.TrimSpace(opts.Format)) {
	case "", "table":
		RenderAuditReport(report)
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return fmt.Errorf("encode JSON report: %w", err)
		}
	default:
		return fmt.Errorf("unsupported output format %q (expected 'table' or 'json')", opts.Format)
	}

	if opts.ExportConfigPath != "" {
		if err := ExportGatewayConfig(opts.ExportConfigPath, report); err != nil {
			return err
		}
		if strings.ToLower(strings.TrimSpace(opts.Format)) != "json" {
			fmt.Printf("\nExported gateway policy config to %s\n", opts.ExportConfigPath)
		} else {
			fmt.Fprintf(os.Stderr, "Exported gateway policy config to %s\n", opts.ExportConfigPath)
		}
	}

	if opts.FailOnPII && len(report.Findings) > 0 {
		totalOccurrences := 0
		for _, f := range report.Findings {
			totalOccurrences += f.Count
		}
		return fmt.Errorf("%w (%d finding group(s), %d total occurrences)", ErrPIIDetected, len(report.Findings), totalOccurrences)
	}

	return nil
}
