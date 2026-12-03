package cli

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadJsonAndJsonlFromSubdirectory(t *testing.T) {
	dir := t.TempDir()

	t.Run("JSON array", func(t *testing.T) {
		p := filepath.Join(dir, "array.json")
		content := `[{"service":"api","status_code":200,"message":"ok"}]`
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		events, err := loadJson(p)
		if err != nil {
			t.Fatalf("loadJson failed: %v", err)
		}
		if len(events) != 1 || events[0]["service"] != "api" {
			t.Fatalf("unexpected events: %+v", events)
		}
	})

	t.Run("JSONL / NDJSON", func(t *testing.T) {
		p := filepath.Join(dir, "events.jsonl")
		content := "{\"service\":\"auth\",\"message\":\"login\"}\n{\"service\":\"billing\",\"latency_ms\":12}\n"
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		events, err := loadJson(p)
		if err != nil {
			t.Fatalf("loadJson failed for JSONL: %v", err)
		}
		if len(events) != 2 {
			t.Fatalf("expected 2 JSONL events, got %d (%+v)", len(events), events)
		}
		if events[0]["service"] != "auth" || events[1]["service"] != "billing" {
			t.Fatalf("unexpected JSONL events: %+v", events)
		}
	})

	t.Run("Gzipped NDJSON", func(t *testing.T) {
		p := filepath.Join(dir, "events.jsonl.gz")
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		if _, err := gz.Write([]byte("{\"service\":\"edge\",\"message\":\"GET /healthz\"}\n{\"service\":\"api\",\"message\":\"ok\"}\n")); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, gzBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		events, err := loadJson(p)
		if err != nil {
			t.Fatalf("loadJson failed for .gz: %v", err)
		}
		if len(events) != 2 || events[0]["service"] != "edge" {
			t.Fatalf("unexpected gzipped events: %+v", events)
		}
	})

	t.Run("Stream reader directly", func(t *testing.T) {
		var count int
		err := streamLogsFromReader(strings.NewReader(`[{"service":"a"},{"service":"b"}]`), func(ev map[string]any) {
			count++
		})
		if err != nil {
			t.Fatalf("streamLogsFromReader failed: %v", err)
		}
		if count != 2 {
			t.Fatalf("expected 2 streamed events, got %d", count)
		}
	})
}

func TestAnalyzeErrors(t *testing.T) {
	if err := Analyze(""); err == nil {
		t.Fatal("expected error for empty file path")
	}
	if err := Analyze(t.TempDir()); err == nil {
		t.Fatal("expected error when passing a directory")
	}
}
