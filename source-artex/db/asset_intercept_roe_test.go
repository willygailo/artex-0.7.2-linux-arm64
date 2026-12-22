package db

import (
	"testing"
	"time"
)

func TestBuiltinFuzzyTLDMatchesBoundaryOnly(t *testing.T) {
	rules := []AssetInterceptRule{
		{Enabled: true, Builtin: true, Kind: "fuzzy_domain", Pattern: ".gov", Note: "gov"},
		{Enabled: true, Builtin: true, Kind: "fuzzy_domain", Pattern: ".edu", Note: "edu"},
	}
	// Real .gov / .edu must match
	for _, host := range []string{"agency.gov", "portal.agency.gov", "gov", "uni.edu"} {
		if _, _, ok := MatchAssetInterceptRules(rules, []string{host}, nil, nil); !ok {
			t.Fatalf("expected built-in TLD rule to match %q", host)
		}
	}
	// Unrelated domains merely containing .gov/.edu substring must NOT match
	for _, host := range []string{"my.gov-demo.com", "my.edu-portal.io", "education.ph", "example.com"} {
		if r, v, ok := MatchAssetInterceptRules(rules, []string{host}, nil, nil); ok {
			t.Fatalf("false positive match on %q via %+v (%q)", host, r, v)
		}
	}
}

func TestEvaluateAssetGateWithRoE(t *testing.T) {
	now := time.Now()
	future := now.Add(24 * time.Hour)
	past := now.Add(-1 * time.Hour)

	builtinGov := AssetInterceptRule{Enabled: true, Builtin: true, Kind: "fuzzy_domain", Pattern: ".gov", Note: "gov"}
	opBlock := AssetInterceptRule{Enabled: true, Builtin: false, Kind: "exact_domain", Pattern: "prod-db.agency.gov", Note: "off-limits"}
	exactAllow := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "portal.agency.gov"}
	fuzzyAllow := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "fuzzy_domain", Pattern: ".gov"}
	cidrWide := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "cidr", Pattern: "0.0.0.0/0"}
	cidrBounded := AssetInterceptRule{Enabled: true, Action: "allow", Kind: "cidr", Pattern: "203.0.113.0/24"}

	// 1. Blocked without RoE
	if d := EvaluateAssetGateWithRoE([]AssetInterceptRule{builtinGov}, []AssetInterceptRule{exactAllow}, nil, now, []string{"portal.agency.gov"}, nil, nil); d.Allowed {
		t.Fatal("expected .gov to be blocked without RoE")
	}
	// 2. Blocked with expired RoE
	if d := EvaluateAssetGateWithRoE([]AssetInterceptRule{builtinGov}, []AssetInterceptRule{exactAllow}, &TaskRoE{AuthRef: "SOW-1", ExpiresAt: &past}, now, []string{"portal.agency.gov"}, nil, nil); d.Allowed {
		t.Fatal("expected .gov to be blocked with expired RoE")
	}
	// 3. Fuzzy wildcard allow cannot override built-in .gov
	if d := EvaluateAssetGateWithRoE([]AssetInterceptRule{builtinGov}, []AssetInterceptRule{fuzzyAllow}, &TaskRoE{AuthRef: "SOW-1", ExpiresAt: &future}, now, []string{"portal.agency.gov"}, nil, nil); d.Allowed {
		t.Fatal("fuzzy allow must not override built-in block")
	}
	// 4. Unbounded CIDR /0 cannot override built-in block
	if IsBoundedOverrideRule(cidrWide) {
		t.Fatal("0.0.0.0/0 must not be treated as bounded override")
	}
	if !IsBoundedOverrideRule(cidrBounded) {
		t.Fatal("203.0.113.0/24 should be treated as bounded override")
	}
	// 5. Active RoE + exact allow DOES permit authorized .gov host and sets Overridden=true
	if d := EvaluateAssetGateWithRoE([]AssetInterceptRule{builtinGov}, []AssetInterceptRule{exactAllow}, &TaskRoE{AuthRef: "SOW-1", ExpiresAt: &future}, now, []string{"portal.agency.gov"}, nil, nil); !d.Allowed || !d.Overridden {
		t.Fatalf("expected active RoE + exact allow to permit portal.agency.gov, got %+v", d)
	}
	// 6. Explicit operator block ALWAYS wins even with active RoE
	if d := EvaluateAssetGateWithRoE([]AssetInterceptRule{builtinGov, opBlock}, []AssetInterceptRule{exactAllow, {Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "prod-db.agency.gov"}}, &TaskRoE{AuthRef: "SOW-1", ExpiresAt: &future}, now, []string{"prod-db.agency.gov"}, nil, nil); d.Allowed {
		t.Fatal("operator block rule must always win even under active RoE")
	}
	// 7. Normal .ph / .io / .com allowed by default
	for _, host := range []string{"app.example.ph", "api.example.io", "web.example.com"} {
		if d := EvaluateAssetGateWithRoE([]AssetInterceptRule{builtinGov}, nil, nil, now, []string{host}, nil, nil); !d.Allowed {
			t.Fatalf("expected %s to be allowed by default, got %+v", host, d)
		}
	}
}
