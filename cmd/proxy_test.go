package cmd

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadHashKey(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "key")
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(file, []byte("from-file-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, env, want string
		wantErr         bool
	}{
		{"", "", "", false},
		{"", "from-env", "from-env", false},
		{file, "from-env", "from-file-0123456789", false},
		{empty, "from-env", "", true},
		{filepath.Join(dir, "missing"), "from-env", "", true},
	} {
		got, err := loadHashKey(c.path, c.env)
		if string(got) != c.want || (err != nil) != c.wantErr {
			t.Errorf("loadHashKey(%q, %q) = %q, %v", c.path, c.env, got, err)
		}
	}
}

func TestLoadHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "headers")
	if err := os.WriteFile(path, []byte("# vendor\nApi-Key=file\nAuthorization: Basic abc==\r\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadHeaders([]string{"X-Team=flag"}, path, "api-key=env\nX-Team=env\nX-Env=env")
	want := map[string]string{"Api-Key": "file", "Authorization": "Basic abc==", "X-Team": "flag", "X-Env": "env"}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("got %v, %v; want %v", got, err, want)
	}

	if err := os.WriteFile(path, []byte("ok=1\nnot-a-real-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, load := range map[string]func() (map[string]string, error){
		"file": func() (map[string]string, error) { return loadHeaders(nil, path, "") },
		"flag": func() (map[string]string, error) { return loadHeaders([]string{"not-a-real-key"}, "", "") },
		"env":  func() (map[string]string, error) { return loadHeaders(nil, "", "=not-a-real-key") },
	} {
		if _, err := load(); err == nil || strings.Contains(err.Error(), "not-a-real-key") {
			t.Errorf("%s: want an error that doesn't show the text, got %v", name, err)
		}
	}

	if err := os.WriteFile(path, []byte("# nothing yet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadHeaders(nil, path, "X-Env=env"); err == nil {
		t.Error("accepted a headers file with no headers")
	}
}
