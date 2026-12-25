package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justcompile/vartio/pkg/cli"
)

func TestVersionFlag(t *testing.T) {
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"--version"})
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetArgs(nil)
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if want := "vartio version " + buildVersion() + "\n"; out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestAnalyzeBinaryE2E(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "vartio")

	buildCmd := exec.Command("go", "build", "-o", binPath, "..")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build vartio binary: %v\n%s", err, string(out))
	}

	logsPath := filepath.Join(dir, "sample.ndjson")
	ndjson := strings.Join([]string{
		`{"service":"edge","message":"GET /healthz HTTP/1.1 200 OK"}`,
		`{"service":"billing","message":"User mikko@example.fi paid with FI2112345600000785"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(logsPath, []byte(ndjson), 0o600); err != nil {
		t.Fatal(err)
	}

	policyPath := filepath.Join(dir, "policy.yaml")
	runCmd := exec.Command(binPath, "analyze",
		"--file", logsPath,
		"--duration", "5m",
		"--rate", "3.00",
		"--export-config", policyPath,
	)
	out, err := runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("vartio analyze failed: %v\n%s", err, string(out))
	}

	stdout := string(out)
	for _, want := range []string{
		"vartio Telemetry & GDPR Audit Report",
		"5m0s sample -> extrapolated to 30 days",
		"at €3.00/GB",
		"TOP NOISY PATTERNS",
		"EU / GDPR COMPLIANCE RISKS DETECTED",
		"Valid Nordic/EU IBANs: 1 occurrences (service: billing)",
		"Exported gateway policy config to",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("expected stdout to contain %q, got:\n%s", want, stdout)
		}
	}

	policyRaw, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read exported policy: %v", err)
	}
	policyStr := string(policyRaw)
	if !strings.Contains(policyStr, "action: drop") || !strings.Contains(policyStr, "unless:") || !strings.Contains(policyStr, "type: iban") {
		t.Fatalf("unexpected exported policy YAML:\n%s", policyStr)
	}

	// Verify `vartio validate --policy` compiles exported `unless:` expressions cleanly
	valCmd := exec.Command(binPath, "validate", "--policy", policyPath)
	if valOut, err := valCmd.CombinedOutput(); err != nil {
		t.Fatalf("vartio validate failed on exported policy: %v\n%s", err, string(valOut))
	}

	// Also verify streaming from stdin (`--file -`)
	stdinCmd := exec.Command(binPath, "analyze", "--file", "-", "--duration", "5m")
	stdinCmd.Stdin = strings.NewReader(ndjson)
	stdinOut, err := stdinCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("vartio analyze --file - failed: %v\n%s", err, string(stdinOut))
	}
	if !strings.Contains(string(stdinOut), "Valid Nordic/EU IBANs: 1 occurrences") {
		t.Fatalf("expected IBAN finding from stdin stream, got:\n%s", string(stdinOut))
	}

	// Verify `vartio demo --provider newrelic --format json` resolves preset vendor profile + egress
	demoCmd := exec.Command(binPath, "demo", "--provider", "newrelic", "--format", "json")
	demoOut, err := demoCmd.Output()
	if err != nil {
		t.Fatalf("vartio demo --provider newrelic --format json failed: %v", err)
	}
	var demoReport cli.AuditReport
	if err := json.Unmarshal(demoOut, &demoReport); err != nil {
		t.Fatalf("unmarshal demo JSON output: %v\n%s", err, string(demoOut))
	}
	if demoReport.TotalEvents < 5000 || len(demoReport.Findings) < 4 {
		t.Fatalf("unexpected demo report metrics: total=%d findings=%d", demoReport.TotalEvents, len(demoReport.Findings))
	}
	if demoReport.Provider != "New Relic (EU)" || demoReport.RatePerGB != 0.35 || demoReport.EgressRatePerGB != 0.09 {
		t.Fatalf("unexpected New Relic preset pricing in JSON report: provider=%q rate=%.2f egress=%.2f",
			demoReport.Provider, demoReport.RatePerGB, demoReport.EgressRatePerGB)
	}

	// Verify scaled dataset generation (`--scale 5` -> 31,025 events) + analyze streaming
	scaledPath := filepath.Join(dir, "scaled.ndjson")
	scaleCmd := exec.Command(binPath, "demo", "--scale", "5", "--write-sample", scaledPath, "--format", "json")
	if out, err := scaleCmd.CombinedOutput(); err != nil {
		t.Fatalf("vartio demo --scale 5 failed: %v\n%s", err, string(out))
	}
	scaledAnalyze := exec.Command(binPath, "analyze", "--file", scaledPath, "--provider", "datadog", "--cloud", "aws-nat", "--format", "json")
	scaledOut, err := scaledAnalyze.Output()
	if err != nil {
		t.Fatalf("vartio analyze on scaled dataset failed: %v", err)
	}
	var scaledReport cli.AuditReport
	if err := json.Unmarshal(scaledOut, &scaledReport); err != nil {
		t.Fatalf("unmarshal scaled JSON output: %v", err)
	}
	if scaledReport.TotalEvents != 31025 || scaledReport.BloatEvents != 18000 || scaledReport.EgressSavingsEUR <= 0 {
		t.Fatalf("unexpected scaled report metrics: total=%d bloat=%d egressSavings=%.2f",
			scaledReport.TotalEvents, scaledReport.BloatEvents, scaledReport.EgressSavingsEUR)
	}

	// Verify `--fail-on-pii` exits with non-zero code when PII is present
	failCmd := exec.Command(binPath, "analyze", "--file", logsPath, "--fail-on-pii")
	if err := failCmd.Run(); err == nil {
		t.Fatal("expected non-zero exit code when running with --fail-on-pii on logs containing PII")
	}
}
