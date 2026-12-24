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
