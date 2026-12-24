package guard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRotatingAuditWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	w, err := NewRotatingAuditWriter(path, 64, 2)
	if err != nil {
		t.Fatalf("NewRotatingAuditWriter: %v", err)
	}
	defer w.Close()
	line := []byte(`{"ts":1,"tool":"Bash","action":"allow","reason":"ok"}` + "\n")
	for i := 0; i < 4; i++ {
		if _, err := w.Write(line); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected rotated file %s.1: %v", path, err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat active audit file: %v", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected 0600 perms on audit file, got %o", fi.Mode().Perm())
	}
}
