package brain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadManifestDocsSecurityAndRedaction(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "00-gov")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	// Valid curated doc containing a synthetic key that must be redacted.
	validPath := filepath.Join(sub, "guide.md")
	if err := os.WriteFile(validPath, []byte("# Guide\nNever commit AKIAIOSFODNN7EXAMPLE in code."), 0o600); err != nil {
		t.Fatal(err)
	}
	// Unmanifested raw numeric script — must be ignored completely.
	if err := os.WriteFile(filepath.Join(dir, "52999.py"), []byte("print('raw')"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Outside file targeted by traversal / symlink.
	outside := filepath.Join(t.TempDir(), "secret.md")
	if err := os.WriteFile(outside, []byte("outside secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(sub, "link.md")
	_ = os.Symlink(outside, linkPath)

	manifest := `{
  "schema_version": "1.0",
  "docs": [
    {"path": "00-gov/guide.md", "source_type": "policy", "source_key": "KB-TEST-1", "title": "Guide"},
    {"path": "../secret.md", "source_type": "policy", "source_key": "KB-BAD-TRAV", "title": "Trav"},
    {"path": "00-gov/link.md", "source_type": "policy", "source_key": "KB-BAD-LINK", "title": "Link"},
    {"path": "52999.py", "source_type": "policy", "source_key": "KB-BAD-PY", "title": "Raw"}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	docs, stats, err := LoadManifestDocs(dir)
	if err != nil {
		t.Fatalf("LoadManifestDocs error: %v", err)
	}
	if len(docs) != 1 || docs[0].SourceKey != "KB-TEST-1" {
		t.Fatalf("expected exactly 1 valid doc, got %d (%+v)", len(docs), docs)
	}
	if stats.Skipped != 3 {
		t.Fatalf("expected 3 rejected manifest entries, got %+v", stats)
	}
	if strings.Contains(docs[0].Body, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected secret redaction in KB body, got: %s", docs[0].Body)
	}
}

func TestRepoKnowledgeManifestLoadsAllPacks(t *testing.T) {
	dir := filepath.Join("..", "..", "Memory-Research-Autumn", "knowledge")
	docs, stats, err := LoadManifestDocs(dir)
	if err != nil {
		t.Fatalf("LoadManifestDocs repo knowledge: %v", err)
	}
	if stats.Skipped != 0 || len(docs) != 12 {
		t.Fatalf("expected 12 valid repo KB docs with 0 skipped, got %d skipped=%d errors=%v", len(docs), stats.Skipped, stats.Errors)
	}
}
