package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDemoAndFailOnPII(t *testing.T) {
	dir := t.TempDir()
	samplePath := filepath.Join(dir, "demo.ndjson")
	policyPath := filepath.Join(dir, "demo-policy.yaml")

	err := Demo(DemoOptions{
		AuditOptions: AuditOptions{
			RatePerGB:        2.50,
			ExportConfigPath: policyPath,
			FailOnPII:        true,
		},
		WriteSamplePath: samplePath,
	})
	if !errors.Is(err, ErrPIIDetected) {
		t.Fatalf("expected ErrPIIDetected when FailOnPII=true, got %v", err)
	}

	info, err := os.Stat(samplePath)
	if err != nil || info.Size() == 0 {
		t.Fatalf("expected non-empty sample file at %s, err=%v", samplePath, err)
	}
	if _, err := os.Stat(policyPath); err != nil {
		t.Fatalf("expected exported policy file at %s: %v", policyPath, err)
	}
}
