package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/justcompile/vartio/pkg/engine"
)

// ErrPIIDetected is returned when --fail-on-pii is enabled and at least one PII/secret finding is detected.
var ErrPIIDetected = errors.New("unmasked PII or secrets detected in logs")

type GatewayPolicy = engine.Policy
type DropPatternRule = engine.DropPatternRule
type PIIRedactRule = engine.PIIRedactRule

// LoadGatewayPolicy parses a YAML gateway policy file from disk.
func LoadGatewayPolicy(path string) (GatewayPolicy, error) {
	return engine.LoadPolicy(path)
}

// DefaultGatewayPolicy returns a baseline policy dropping standard noise classes and scrubbing all supported PII.
func DefaultGatewayPolicy() GatewayPolicy {
	return engine.DefaultPolicy()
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
		var unlessExpr string
		switch class {
		case "health_check":
			unlessExpr = engine.DefaultHealthCheckException
		case "debug_log":
			unlessExpr = engine.DefaultDebugException
		case "oversized_payload":
			unlessExpr = engine.DefaultOversizedException
		}
		policy.DropPatterns = append(policy.DropPatterns, DropPatternRule{
			Template: p.Template,
			Class:    class,
			Action:   "drop",
			Unless:   unlessExpr,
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
		if engine.IsHighSeverityPII(t) {
			action = "redact"
		}
		policy.PIIRules = append(policy.PIIRules, PIIRedactRule{
			Type:     t,
			Action:   action,
			Services: servicesByType[t],
		})
	}

	return engine.SavePolicy(path, policy)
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
