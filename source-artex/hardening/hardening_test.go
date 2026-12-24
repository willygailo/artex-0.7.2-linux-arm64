package hardening

import (
	"path/filepath"
	"testing"
)

func TestLoadAllTenPolicyPacks(t *testing.T) {
	dir := filepath.Join("..", "..", "policies", "hardening")
	packs, err := LoadPolicies(dir)
	if err != nil {
		t.Fatalf("LoadPolicies failed: %v", err)
	}
	if len(packs) < 13 {
		t.Fatalf("expected >=13 policy packs, got %d", len(packs))
	}
	for _, p := range packs {
		for _, c := range p.Controls {
			if c.ID == "" || c.Title == "" || len(c.Frameworks) == 0 || c.Remediation == "" {
				t.Fatalf("incomplete control in %s: %+v", p.Slug, c)
			}
		}
	}
}

func TestComputeDriftDetectsRegressionAndImprovement(t *testing.T) {
	prev := Snapshot{
		Score: 88,
		Domains: []DomainStatus{
			{Domain: "TLS & Transport", Status: "pass", FindingsCount: 0},
			{Domain: "Secrets Hygiene", Status: "critical_gap", FindingsCount: 2},
		},
	}
	curr := Snapshot{
		Score: 80,
		Domains: []DomainStatus{
			{Domain: "TLS & Transport", Status: "needs_hardening", FindingsCount: 1},
			{Domain: "Secrets Hygiene", Status: "pass", FindingsCount: 0},
		},
	}
	d := ComputeDrift(prev, curr)
	if d.ScoreDelta != -8 || len(d.RegressedDomains) != 1 || len(d.ImprovedDomains) != 1 {
		t.Fatalf("unexpected drift delta: %+v", d)
	}
}
