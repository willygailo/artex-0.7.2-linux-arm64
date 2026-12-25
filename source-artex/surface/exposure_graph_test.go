package surface

import (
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
}
