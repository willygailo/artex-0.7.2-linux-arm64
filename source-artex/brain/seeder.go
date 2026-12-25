package brain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	kbManifestFilename = "manifest.json"
	maxSeedDocBytes    = 32 * 1024
)

// KBManifest declares the strict allowlist of curated Markdown files to seed.
type KBManifest struct {
	SchemaVersion string            `json:"schema_version"`
	Docs          []KBManifestEntry `json:"docs"`
}

// KBManifestEntry describes one curated defensive knowledge pack.
type KBManifestEntry struct {
	Path       string   `json:"path"`
	SourceType string   `json:"source_type"`
	SourceKey  string   `json:"source_key"`
	Title      string   `json:"title"`
	Roles      []string `json:"roles,omitempty"`
	Layers     []string `json:"layers,omitempty"`
	Waves      []int    `json:"waves,omitempty"`
}

// SeedStats summarizes one manifest seeding pass.
type SeedStats struct {
	Seeded  int      `json:"seeded"`
	Skipped int      `json:"skipped"`
	Errors  []string `json:"errors,omitempty"`
}

// LoadManifestDocs parses manifest.json and returns sanitized KBDocument entries
// strictly restricted to regular .md files inside dir (rejects traversal, symlinks,
// non-.md files, and oversized docs). Unmanifested files are never touched.
func LoadManifestDocs(dir string) ([]KBDocument, SeedStats, error) {
	var stats SeedStats
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, stats, err
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return nil, stats, err
	}
	manPath := filepath.Join(realDir, kbManifestFilename)
	rawMan, err := os.ReadFile(manPath)
	if err != nil {
		return nil, stats, fmt.Errorf("read %s: %w", kbManifestFilename, err)
	}
	var man KBManifest
	if err := json.Unmarshal(rawMan, &man); err != nil {
		return nil, stats, fmt.Errorf("parse %s: %w", kbManifestFilename, err)
	}
	if man.SchemaVersion != "1.0" {
		return nil, stats, fmt.Errorf("unsupported knowledge manifest schema_version %q", man.SchemaVersion)
	}

	docs := make([]KBDocument, 0, len(man.Docs))
	for _, entry := range man.Docs {
		doc, err := loadSingleManifestDoc(realDir, entry)
		if err != nil {
			stats.Skipped++
			stats.Errors = append(stats.Errors, fmt.Sprintf("%s: %v", entry.SourceKey, err))
			continue
		}
		docs = append(docs, doc)
	}
	return docs, stats, nil
}

func loadSingleManifestDoc(realDir string, entry KBManifestEntry) (KBDocument, error) {
	rel := strings.TrimSpace(entry.Path)
	if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, "..") {
		return KBDocument{}, errors.New("invalid relative path")
	}
	cleanRel := filepath.Clean(filepath.FromSlash(rel))
	if strings.HasPrefix(cleanRel, "..") || !strings.EqualFold(filepath.Ext(cleanRel), ".md") {
		return KBDocument{}, errors.New("only relative .md files inside knowledge root are allowed")
	}
	// Block numbered raw archive filenames even if accidentally listed.
	base := filepath.Base(cleanRel)
	if len(base) > 0 && base[0] >= '0' && base[0] <= '9' {
		return KBDocument{}, errors.New("numeric raw filenames are quarantined and rejected")
	}
	target := filepath.Join(realDir, cleanRel)
	info, err := os.Lstat(target)
	if err != nil {
		return KBDocument{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return KBDocument{}, errors.New("symlinks and non-regular files are rejected")
	}
	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return KBDocument{}, err
	}
	prefix := realDir + string(filepath.Separator)
	if !strings.HasPrefix(realTarget, prefix) {
		return KBDocument{}, errors.New("resolved path escapes knowledge root")
	}
	if info.Size() > maxSeedDocBytes {
		return KBDocument{}, fmt.Errorf("file exceeds %d byte safety cap", maxSeedDocBytes)
	}
	bodyBytes, err := os.ReadFile(realTarget)
	if err != nil {
		return KBDocument{}, err
	}
	meta, _ := json.Marshal(map[string]any{
		"path":   filepath.ToSlash(cleanRel),
		"roles":  entry.Roles,
		"layers": entry.Layers,
		"waves":  entry.Waves,
	})
	return SanitizeDocument(KBDocument{
		SourceType: entry.SourceType,
		SourceKey:  entry.SourceKey,
		Title:      entry.Title,
		Body:       string(bodyBytes),
		Metadata:   meta,
	})
}

// SeedFromDir loads only manifest-listed curated .md docs and upserts them into kb_documents.
func SeedFromDir(ctx context.Context, st *Store, dir string) (SeedStats, error) {
	docs, stats, err := LoadManifestDocs(dir)
	if err != nil {
		return stats, err
	}
	for _, doc := range docs {
		if _, uerr := st.UpsertKBDocument(ctx, doc); uerr != nil {
			stats.Skipped++
			stats.Errors = append(stats.Errors, fmt.Sprintf("%s: %v", doc.SourceKey, uerr))
			continue
		}
		stats.Seeded++
	}
	return stats, nil
}
