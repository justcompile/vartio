package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justcompile/vartio/pkg/engine"
	"go.yaml.in/yaml/v3"
)

func TestExportGatewayConfig(t *testing.T) {
	report := AuditReport{
		TopNoisyPatterns: []PatternStat{
			{Template: "GET /healthz", IsNoise: true, NoiseReason: "health_check"},
			{Template: "normal request", IsNoise: false},
		},
		Findings: []PIIFinding{
			{Type: engine.PIIHetu, Service: "onboarding", Count: 2},
			{Type: engine.PIIEmail, Service: "billing", Count: 5},
		},
	}

	outPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := ExportGatewayConfig(outPath, report); err != nil {
		t.Fatalf("ExportGatewayConfig failed: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read exported file: %v", err)
	}

	var parsed GatewayPolicy
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal exported YAML: %v\n%s", err, string(raw))
	}

	if parsed.Version != "1" {
		t.Fatalf("expected version '1', got %q", parsed.Version)
	}
	if len(parsed.DropPatterns) != 1 || parsed.DropPatterns[0].Action != "drop" {
		t.Fatalf("unexpected drop patterns: %+v", parsed.DropPatterns)
	}
	if len(parsed.PIIRules) != 2 {
		t.Fatalf("expected 2 PII rules, got %+v", parsed.PIIRules)
	}
	if !strings.Contains(string(raw), "action: redact") || !strings.Contains(string(raw), "action: hash") {
		t.Fatalf("expected redact and hash actions in YAML:\n%s", string(raw))
	}
}
