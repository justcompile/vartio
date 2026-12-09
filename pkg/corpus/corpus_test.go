package corpus

import (
	"testing"

	"github.com/justcompile/vartio/pkg/cli"
	"github.com/justcompile/vartio/pkg/engine"
	"github.com/justcompile/vartio/pkg/proxy"
)

func TestEmbeddedWildZeroFalsePositives(t *testing.T) {
	ds := BuildGoldenDataset(EmbeddedWildLogs(), GeneratorOptions{
		Seed:           99,
		TargetWildRows: len(EmbeddedWildLogs()),
	})

	baseReport := cli.BuildAuditReport(ds.BaselineEvents, cli.AuditOptions{RatePerGB: 2.50})
	if baseReport.BloatEvents != 0 {
		t.Fatalf("expected 0 bloat events in clean wild seed corpus, got %d", baseReport.BloatEvents)
	}
	if len(baseReport.Findings) != 0 {
		t.Fatalf("expected 0 false-positive PII findings in clean wild seed corpus, got %+v", baseReport.Findings)
	}
}

func TestGoldenCorpusDifferentialAnalyzeAndProxy(t *testing.T) {
	ds := BuildGoldenDataset(EmbeddedWildLogs(), GeneratorOptions{
		Seed:           20261208,
		TargetWildRows: 3000,
		InjectionScale: 4,
	})

	baseReport := cli.BuildAuditReport(ds.BaselineEvents, cli.AuditOptions{RatePerGB: 2.50})
	mixedReport := cli.BuildAuditReport(ds.MixedEvents, cli.AuditOptions{RatePerGB: 2.50})

	if err := VerifyAuditDifferential(baseReport, mixedReport, ds.Manifest); err != nil {
		t.Fatalf("VerifyAuditDifferential failed: %v", err)
	}

	ndjson, err := ds.EncodeNDJSON()
	if err != nil {
		t.Fatalf("EncodeNDJSON: %v", err)
	}

	rules, err := engine.CompileRuleEngine(engine.DefaultPolicy())
	if err != nil {
		t.Fatalf("CompileRuleEngine: %v", err)
	}
	metrics := proxy.NewMetrics()
	fwdBytes, kept, dropped, err := proxy.ProcessJSONBatch(ndjson, rules, metrics)
	if err != nil {
		t.Fatalf("ProcessJSONBatch: %v", err)
	}

	if err := VerifyProxyOutput(fwdBytes, kept, dropped, baseReport.BloatEvents, ds.Manifest); err != nil {
		t.Fatalf("VerifyProxyOutput failed: %v", err)
	}
}
