package cmd

import (
	"os"
	"path/filepath"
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
