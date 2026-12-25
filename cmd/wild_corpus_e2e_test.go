package cmd

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/justcompile/vartio/pkg/cli"
	"github.com/justcompile/vartio/pkg/corpus"
)

func getFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestWildCorpusBinaryE2E validates both `vartio analyze` and `vartio proxy` end-to-end
// against a diverse wild log corpus with seeded Golden Manifest ground-truth verification.
// If VARTIO_WILD_LOG_DIR is set (e.g. to downloaded Loghub datasets in CI), those wild
// logs are used; otherwise the 10-ecosystem embedded wild corpus is used.
func TestWildCorpusBinaryE2E(t *testing.T) {
	var wildEntries []corpus.WildEntry
	if wildDir := os.Getenv("VARTIO_WILD_LOG_DIR"); wildDir != "" {
		loaded, err := corpus.LoadWildLogDir(wildDir)
		if err != nil {
			t.Fatalf("LoadWildLogDir(%q): %v", wildDir, err)
		}
		if len(loaded) == 0 {
			t.Fatalf("no log lines found in VARTIO_WILD_LOG_DIR=%q", wildDir)
		}
		t.Logf("Loaded %d real wild log lines from %s", len(loaded), wildDir)
		wildEntries = loaded
	} else {
		wildEntries = corpus.EmbeddedWildLogs()
	}

	ds := corpus.BuildGoldenDataset(wildEntries, corpus.GeneratorOptions{
		Seed:           424242,
		TargetWildRows: 4000,
		InjectionScale: 5,
	})

	dir := t.TempDir()
	binPath := filepath.Join(dir, "vartio")
	if out, err := exec.Command("go", "build", "-o", binPath, "..").CombinedOutput(); err != nil {
		t.Fatalf("go build vartio failed: %v\n%s", err, string(out))
	}

	// Write baseline and mixed NDJSON files
	baselinePath := filepath.Join(dir, "baseline.ndjson")
	if err := writeNDJSONFile(baselinePath, ds.BaselineEvents); err != nil {
		t.Fatalf("write baseline: %v", err)
	}

	mixedBytes, err := ds.EncodeNDJSON()
	if err != nil {
		t.Fatalf("EncodeNDJSON: %v", err)
	}
	mixedPath := filepath.Join(dir, "mixed.ndjson")
	if err := os.WriteFile(mixedPath, mixedBytes, 0o600); err != nil {
		t.Fatalf("write mixed: %v", err)
	}

	// 1. Run `vartio analyze` on baseline vs mixed and assert exact differential Golden Manifest match
	baseReport := runAnalyzeJSON(t, binPath, baselinePath)
	mixedReport := runAnalyzeJSON(t, binPath, mixedPath)

	if err := corpus.VerifyAuditDifferential(baseReport, mixedReport, ds.Manifest); err != nil {
		t.Fatalf("Golden Manifest audit verification failed: %v", err)
	}
	t.Logf("Verified Golden Audit Differential across %d events (baseline=%d, injected=%d, bloat_delta=%d)",
		mixedReport.TotalEvents, baseReport.TotalEvents, ds.Manifest.InjectedTotalEvents, ds.Manifest.InjectedBloatEvents)

	// 2. Run `vartio proxy` forwarding to a mock upstream collector and verify zero PII leaks + 100% exception survival
	var mu sync.Mutex
	var forwardedBuf bytes.Buffer
	var forwardedLines int

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var reader io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			defer gz.Close()
			reader = gz
		}
		chunk, err := io.ReadAll(reader)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		lines := bytes.Count(bytes.TrimSpace(chunk), []byte("\n"))
		if len(bytes.TrimSpace(chunk)) > 0 {
			lines++
		}
		mu.Lock()
		forwardedBuf.Write(chunk)
		if len(chunk) > 0 && chunk[len(chunk)-1] != '\n' {
			forwardedBuf.WriteByte('\n')
		}
		forwardedLines += lines
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	httpPort := getFreeTCPPort(t)
	metricsPort := getFreeTCPPort(t)

	proxyCmd := exec.Command(binPath, "proxy",
		"--listen-http", fmt.Sprintf("127.0.0.1:%d", httpPort),
		"--listen-grpc", "0",
		"--metrics-addr", fmt.Sprintf("127.0.0.1:%d", metricsPort),
		"--upstream", upstream.URL+"/v1/logs",
	)
	if err := proxyCmd.Start(); err != nil {
		t.Fatalf("start vartio proxy: %v", err)
	}
	defer func() {
		_ = proxyCmd.Process.Signal(os.Interrupt)
		_ = proxyCmd.Wait()
	}()

	// Wait for proxy readiness
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/healthz", metricsPort)
	ready := false
	for i := 0; i < 400; i++ {
		if resp, err := http.Get(healthURL); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Fatal("vartio proxy did not become healthy within 10s")
	}

	// Stream mixed NDJSON in 2,000-line batches to `vartio proxy`
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d/v1/logs", httpPort)
	sendNDJSONInBatches(t, proxyURL, mixedBytes, 2000)

	mu.Lock()
	gotForwarded := forwardedLines
	gotBytes := append([]byte(nil), forwardedBuf.Bytes()...)
	mu.Unlock()

	gotDropped := ds.Manifest.TotalEvents - gotForwarded
	if err := corpus.VerifyProxyOutput(gotBytes, gotForwarded, gotDropped, baseReport.BloatEvents, ds.Manifest); err != nil {
		t.Fatalf("Golden Manifest proxy verification failed: %v", err)
	}
	t.Logf("Verified Golden Proxy Output: forwarded=%d dropped=%d secrets_blocked=%d exceptions_preserved=%d",
		gotForwarded, gotDropped, len(ds.Manifest.RawSecrets), len(ds.Manifest.ProtectedMarkers))
}

func writeNDJSONFile(path string, events []map[string]any) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	bw := bufio.NewWriterSize(f, 256*1024)
	enc := json.NewEncoder(bw)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			return err
		}
	}
	return bw.Flush()
}

func runAnalyzeJSON(t *testing.T, binPath, filePath string) cli.AuditReport {
	t.Helper()
	cmd := exec.Command(binPath, "analyze", "--file", filePath, "--duration", "5m", "--format", "json")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("vartio analyze %s failed: %v", filePath, err)
	}
	var rep cli.AuditReport
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatalf("unmarshal analyze JSON: %v\n%s", err, string(out))
	}
	return rep
}

func sendNDJSONInBatches(t *testing.T, url string, ndjson []byte, batchLines int) {
	t.Helper()
	scanner := bufio.NewScanner(bytes.NewReader(ndjson))
	scanner.Buffer(make([]byte, 64*1024), 4<<20)

	var batch bytes.Buffer
	count := 0
	flush := func() {
		if count == 0 {
			return
		}
		resp, err := http.Post(url, "application/x-ndjson", bytes.NewReader(batch.Bytes()))
		if err != nil {
			t.Fatalf("POST batch to proxy: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("proxy returned HTTP %d", resp.StatusCode)
		}
		batch.Reset()
		count = 0
	}

	for scanner.Scan() {
		batch.Write(scanner.Bytes())
		batch.WriteByte('\n')
		count++
		if count >= batchLines {
			flush()
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan mixed NDJSON: %v", err)
	}
	flush()
}
