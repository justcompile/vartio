package proxy

import (
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the generated pages in docs/")

func TestMetricsReferenceIsCurrent(t *testing.T) {
	dir := t.TempDir()
	opts := Options{DryRun: true, TLSCertFile: filepath.Join(dir, "crt"), TLSKeyFile: filepath.Join(dir, "key")} // TLS adds a metric
	cert, key := newAuthority(t, "CA").issue(t, "proxy", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	writeFiles(t, map[string][]byte{opts.TLSCertFile: cert, opts.TLSKeyFile: key})
	s, err := NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	families, err := s.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("---\ntitle: Metrics\nweight: 3\ndescription: What the proxy reports to Prometheus\ngenerated: true\n---\n\n" +
		"<!-- Generated from the code by pkg/proxy/docs_test.go. Don't edit it by hand. -->\n\n" +
		"The proxy serves these at `/metrics` on its `--metrics-addr`, along with the standard Go and process metrics. " +
		"See [Monitoring](../proxy/operations.md#monitoring) for the ones to alert on.\n\n" +
		"| Metric | Type | Meaning |\n|---|---|---|\n")
	for _, f := range families {
		if !strings.HasPrefix(f.GetName(), metricPrefix) {
			continue
		}
		name := "`" + f.GetName() + "`"
		for _, l := range f.GetMetric()[0].GetLabel() {
			name += ", by `" + l.GetName() + "`"
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", name, strings.ToLower(f.GetType().String()), f.GetHelp())
	}

	const path = "../../docs/content/docs/reference/metrics.md"
	if *update {
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != b.String() {
		t.Errorf("%s is out of date; run: go test ./cmd ./pkg/proxy -run ReferenceIsCurrent -update", path)
	}
}
