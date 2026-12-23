// Package hardening loads declarative 10-domain security policy packs from
// policies/hardening/*.yaml and detects posture drift across snapshots.
package hardening

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Control describes one declarative hardening control mapped to frameworks.
type Control struct {
	ID          string   `yaml:"id" json:"id"`
	Title       string   `yaml:"title" json:"title"`
	Severity    string   `yaml:"severity" json:"severity"`
	Keywords    []string `yaml:"keywords" json:"keywords"`
	Frameworks  []string `yaml:"frameworks" json:"frameworks"`
	Remediation string   `yaml:"remediation" json:"remediation"`
	Snippet     string   `yaml:"snippet,omitempty" json:"snippet,omitempty"`
}

// PolicyPack groups controls under one enterprise hardening domain.
type PolicyPack struct {
	Domain   string    `yaml:"domain" json:"domain"`
	Slug     string    `yaml:"slug" json:"slug"`
	Version  string    `yaml:"version" json:"version"`
	Controls []Control `yaml:"controls" json:"controls"`
}

// DomainStatus summarizes one domain inside a posture snapshot.
type DomainStatus struct {
	Domain        string `json:"domain"`
	Status        string `json:"status"` // pass | needs_hardening | critical_gap
	FindingsCount int    `json:"findings_count"`
}

// Snapshot records a point-in-time 10-domain hardening posture.
type Snapshot struct {
	ID        int64          `json:"id"`
	TaskID    *int64         `json:"task_id,omitempty"`
	Score     int            `json:"score"`
	Domains   []DomainStatus `json:"domains"`
	CreatedAt time.Time      `json:"created_at"`
}

// DriftDelta describes changes between two consecutive posture snapshots.
type DriftDelta struct {
	FromScore        int            `json:"from_score"`
	ToScore          int            `json:"to_score"`
	ScoreDelta       int            `json:"score_delta"`
	RegressedDomains []DomainStatus `json:"regressed_domains,omitempty"`
	ImprovedDomains  []DomainStatus `json:"improved_domains,omitempty"`
}

// ResolvePoliciesDir returns the active hardening policy directory, honoring
// ARTEX_POLICIES_DIR before probing container and workspace relative paths.
func ResolvePoliciesDir() string {
	if env := strings.TrimSpace(os.Getenv("ARTEX_POLICIES_DIR")); env != "" {
		return env
	}
	for _, cand := range []string{
		"/app/policies/hardening",
		filepath.Join("..", "policies", "hardening"),
		filepath.Join("policies", "hardening"),
	} {
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			return cand
		}
	}
	return filepath.Join("policies", "hardening")
}

// LoadPolicies reads and validates all *.yaml control packs in dir.
func LoadPolicies(dir string) ([]PolicyPack, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read policy dir %s: %w", dir, err)
	}
	var packs []PolicyPack
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		var p PolicyPack
		if err := yaml.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("parse %s: %w", entry.Name(), err)
		}
		if strings.TrimSpace(p.Domain) == "" || strings.TrimSpace(p.Slug) == "" || len(p.Controls) == 0 {
			return nil, fmt.Errorf("invalid policy pack %s: missing domain/slug/controls", entry.Name())
		}
		packs = append(packs, p)
	}
	sort.Slice(packs, func(i, j int) bool { return packs[i].Slug < packs[j].Slug })
	return packs, nil
}

func statusRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical_gap":
		return 2
	case "needs_hardening":
		return 1
	default:
		return 0
	}
}

// ComputeDrift compares prev and curr snapshots and returns regressions and improvements.
func ComputeDrift(prev, curr Snapshot) DriftDelta {
	delta := DriftDelta{
		FromScore:  prev.Score,
		ToScore:    curr.Score,
		ScoreDelta: curr.Score - prev.Score,
	}
	prevMap := make(map[string]DomainStatus, len(prev.Domains))
	for _, d := range prev.Domains {
		prevMap[d.Domain] = d
	}
	for _, cur := range curr.Domains {
		old, ok := prevMap[cur.Domain]
		if !ok {
			if statusRank(cur.Status) > 0 {
				delta.RegressedDomains = append(delta.RegressedDomains, cur)
			}
			continue
		}
		oldR, curR := statusRank(old.Status), statusRank(cur.Status)
		if curR > oldR || (curR == oldR && cur.FindingsCount > old.FindingsCount) {
			delta.RegressedDomains = append(delta.RegressedDomains, cur)
		} else if curR < oldR || (curR == oldR && cur.FindingsCount < old.FindingsCount) {
			delta.ImprovedDomains = append(delta.ImprovedDomains, cur)
		}
	}
	return delta
}
