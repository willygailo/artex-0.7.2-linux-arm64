package guard

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestCheckCommandTargetsRespectsBuiltInAndRoE(t *testing.T) {
	now := time.Now()
	future := now.Add(24 * time.Hour)
	govBlock := []db.AssetInterceptRule{{Enabled: true, Builtin: true, Kind: "fuzzy_domain", Pattern: ".gov", Note: "gov"}}
	exactAllow := []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "portal.agency.gov"}}

	if blocked, _, _ := CheckCommandTargets("curl -sI https://portal.agency.gov/login", govBlock, nil, nil, now); !blocked {
		t.Fatal("expected curl to .gov without RoE to be blocked")
	}
	if blocked, _, overridden := CheckCommandTargets("curl -sI https://portal.agency.gov/login", govBlock, exactAllow, &db.TaskRoE{AuthRef: "SOW-9", ExpiresAt: &future}, now); blocked || !overridden {
		t.Fatalf("expected active RoE + exact allow to permit command with overridden=true, got blocked=%v overridden=%v", blocked, overridden)
	}
	if blocked, _, _ := CheckCommandTargets("curl -sI https://app.example.ph/api", govBlock, nil, nil, now); blocked {
		t.Fatal("expected .ph target to be allowed")
	}
	if blocked, _, _ := CheckCommandTargets("echo hello world", govBlock, nil, nil, now); blocked {
		t.Fatal("non-target command should not be blocked")
	}
}
