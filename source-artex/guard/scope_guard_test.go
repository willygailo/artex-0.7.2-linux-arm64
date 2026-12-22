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

	customBlock := []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_domain", Pattern: "prod-admin.client.com", Note: "excluded"},
		{Enabled: true, Kind: "cidr", Pattern: "10.99.0.0/24", Note: "restricted subnet"},
	}
	if blocked, _, _ := CheckCommandTargets("dig prod-admin.client.com", customBlock, nil, nil, now); !blocked {
		t.Fatal("expected dig against custom blocked domain to be blocked")
	}
	if blocked, _, _ := CheckCommandTargets("curl -sH 'Host: prod-admin.client.com' https://203.0.113.5/", customBlock, nil, nil, now); !blocked {
		t.Fatal("expected Host header matching custom blocked domain to be blocked")
	}
	if blocked, _, _ := CheckCommandTargets("nmap -sT 10.99.0.42", customBlock, nil, nil, now); !blocked {
		t.Fatal("expected bare IP inside blocked CIDR to be blocked")
	}
	if blocked, _, _ := CheckCommandTargets("cat disc-out/ffuf.json", customBlock, nil, nil, now); blocked {
		t.Fatal("local filename should not be treated as a domain")
	}
}
