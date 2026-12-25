package surface

import (
	"math"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBuildAssetGroupsByDomainCompanyAndSubnet(t *testing.T) {
	cid := int64(7)
	p443, p5432, p8443 := 443, 5432, 8443
	assets := []*db.Asset{
		{ID: 1, Type: "subdomain", RootDomain: "example.com", CompanyID: &cid, IP: "203.0.113.10", Port: &p443},
		{ID: 2, Type: "service", RootDomain: "example.com", CompanyID: &cid, IP: "203.0.113.42", Port: &p5432, ServiceName: "postgresql"},
		{ID: 3, Type: "service", RootDomain: "api.other.test", IP: "198.51.100.5", Port: &p8443},
	}
	findings := []*db.DBFinding{
		{ID: 9, Name: "Exposed PostgreSQL", VulnClass: "database", Severity: "critical"},
	}
	groups, edges := BuildAssetGroups(assets, findings)
	if len(groups) < 4 {
		t.Fatalf("expected groups for domains/company/subnets, got %d: %+v", len(groups), groups)
	}
	if _, ok := edges["subnet:203.0.113.0/24"]; !ok {
		t.Fatalf("expected subnet:203.0.113.0/24 in edges map, got %+v", edges)
	}
	if groups[0].RiskScore == 0 {
		t.Fatalf("expected non-zero risk score on top group, got %+v", groups[0])
	}
}

func TestBuildExposureGraphIsolatesGroups(t *testing.T) {
	p443, p5432 := 443, 5432
	assets := []*db.Asset{
		{ID: 10, Type: "subdomain", RootDomain: "alpha.example", IP: "203.0.113.10", Port: &p443},
		{ID: 11, Type: "service", RootDomain: "alpha.example", IP: "203.0.113.20", Port: &p5432, ServiceName: "postgresql"},
		{ID: 20, Type: "service", RootDomain: "beta.example", IP: "198.51.100.30", Port: &p5432, ServiceName: "mysql"},
	}
	links, _ := BuildExposureGraph(1, assets, nil)
	for _, l := range links {
		if l.SrcAssetID != nil && l.DstAssetID != nil {
			if (*l.SrcAssetID == 10 && *l.DstAssetID == 20) || (*l.SrcAssetID == 20 && *l.DstAssetID == 10) {
				t.Fatalf("unexpected cross-group link between alpha.example and beta.example: %+v", l)
			}
		}
	}
}

func TestBuildExposurePathsAndTopFixes(t *testing.T) {
	p443, p5432 := 443, 5432
	assets := []*db.Asset{
		{ID: 1, Type: "subdomain", RootDomain: "app.example", IP: "203.0.113.10", Port: &p443},
		{ID: 2, Type: "service", RootDomain: "app.example", IP: "203.0.113.20", Port: &p5432, ServiceName: "postgresql"},
		{ID: 3, Type: "endpoint", RootDomain: "app.example", IP: "203.0.113.30"},
	}
	findings := []*db.DBFinding{
		{ID: 101, Name: "Outdated App Runtime", VulnClass: "cve", Severity: "critical", IsKEV: true},
	}
	groups, _ := BuildAssetGroups(assets, findings)
	paths, fixes := BuildExposurePaths(groups, findings)
	if len(paths) == 0 || len(fixes) == 0 {
		t.Fatalf("expected exposure paths and top fixes, got paths=%d fixes=%d", len(paths), len(fixes))
	}
	if !paths[0].HasKEV || paths[0].RiskScore == 0 {
		t.Fatalf("expected KEV-weighted risk score, got %+v", paths[0])
	}
	wantScore := int(math.Round(paths[0].LikelihoodScore * paths[0].ImpactScore))
	if wantScore > 100 {
		wantScore = 100
	}
	if paths[0].RiskScore != wantScore {
		t.Fatalf("expected RiskScore=%d (round(L=%.1f * I=%.1f)), got %d",
			wantScore, paths[0].LikelihoodScore, paths[0].ImpactScore, paths[0].RiskScore)
	}
	if len(paths[0].LikelihoodDrivers) == 0 || len(paths[0].ImpactDrivers) == 0 || !strings.Contains(paths[0].ChainNarrative, "Theoretical read-only path") {
		t.Fatalf("expected drivers and read-only narrative, got %+v", paths[0])
	}
	if fixes[0].RiskReduced <= 0 {
		t.Fatalf("expected positive RiskReduced on top choke-point fix, got %+v", fixes[0])
	}
}

func TestBuildExposurePathsProofAndEPSSWeighting(t *testing.T) {
	p443, p5432 := 443, 5432
	assets := []*db.Asset{
		{ID: 1, Type: "subdomain", RootDomain: "weak.example", IP: "203.0.113.10", Port: &p443},
		{ID: 2, Type: "service", RootDomain: "weak.example", IP: "203.0.113.20", Port: &p5432, ServiceName: "postgresql"},
		{ID: 3, Type: "endpoint", RootDomain: "weak.example", IP: "203.0.113.10"},
		{ID: 4, Type: "subdomain", RootDomain: "strong.example", IP: "198.51.100.10", Port: &p443},
		{ID: 5, Type: "service", RootDomain: "strong.example", IP: "198.51.100.20", Port: &p5432, ServiceName: "postgresql"},
		{ID: 6, Type: "endpoint", RootDomain: "strong.example", IP: "198.51.100.10"},
	}
	weakFinding := &db.DBFinding{
		ID: 1, Name: "Weak Lead", VulnClass: "cve", Severity: "high",
		EPSSScore: 0.05, VerificationState: "unverified",
	}
	strongFinding := &db.DBFinding{
		ID: 2, Name: "Confirmed Strong KEV", VulnClass: "cve", Severity: "high",
		EPSSScore: 0.85, IsKEV: true, VerificationState: "confirmed",
		PoCCommand: "curl -sI https://strong.example", PoCObserved: "HTTP/1.1 200 OK; Server: vulnerable-version-1.0",
	}
	weakGroups, _ := BuildAssetGroups(assets[:3], []*db.DBFinding{weakFinding})
	strongGroups, _ := BuildAssetGroups(assets[3:], []*db.DBFinding{strongFinding})
	weakPaths, _ := BuildExposurePaths(weakGroups, []*db.DBFinding{weakFinding})
	strongPaths, _ := BuildExposurePaths(strongGroups, []*db.DBFinding{strongFinding})
	if len(weakPaths) == 0 || len(strongPaths) == 0 {
		t.Fatalf("expected paths for both groups")
	}
	if strongPaths[0].LikelihoodScore <= weakPaths[0].LikelihoodScore {
		t.Fatalf("expected strong KEV/EPSS likelihood > weak likelihood, got strong=%.1f weak=%.1f",
			strongPaths[0].LikelihoodScore, weakPaths[0].LikelihoodScore)
	}
	if strongPaths[0].RiskScore <= weakPaths[0].RiskScore {
		t.Fatalf("expected strong risk > weak risk, got strong=%d weak=%d",
			strongPaths[0].RiskScore, weakPaths[0].RiskScore)
	}
}
