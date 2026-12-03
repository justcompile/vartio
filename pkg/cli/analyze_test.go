package cli

import (
	"os"
	"path/filepath"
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
}

func TestAnalyzeErrors(t *testing.T) {
	if err := Analyze(""); err == nil {
		t.Fatal("expected error for empty file path")
	}
	if err := Analyze(t.TempDir()); err == nil {
		t.Fatal("expected error when passing a directory")
	}
}
