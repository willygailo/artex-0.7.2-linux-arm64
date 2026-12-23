package surface

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBuildLayerSummariesAndDBPosture(t *testing.T) {
	pgPort := 5432
	assets := []*db.Asset{
		{ID: 1, Type: "root_domain", Domain: "example.com"},
		{ID: 2, Type: "service", ServiceType: "http", URL: "https://app.example.com", Technologies: []string{"nginx", "cloudflare"}},
		{ID: 3, Type: "service", ServiceType: "other", ServiceName: "postgresql", IP: "198.51.100.10", Port: &pgPort},
		{ID: 4, Type: "endpoint", URL: "https://app.example.com/.env"},
	}
	findings := []*db.DBFinding{
		{ID: 10, Severity: "high", VulnClass: "DNS", Name: "Missing DMARC policy"},
		{ID: 11, Severity: "critical", VulnClass: "Database", Name: "Unauthenticated PostgreSQL backup dump exposure"},
		{ID: 12, Severity: "high", VulnClass: "Secrets", Name: "Exposed .env config secret"},
		{ID: 13, Severity: "medium", VulnClass: "TLS", Name: "Weak HSTS header"},
	}

	layers := BuildLayerSummaries(assets, findings)
	if len(layers) != 5 {
		t.Fatalf("expected 5 layers, got %d", len(layers))
	}
	byKey := map[string]LayerSummary{}
	for _, l := range layers {
		byKey[l.Key] = l
	}
	if byKey[LayerDB].Status != "critical_gap" || byKey[LayerDB].TargetBox != "Access, Encryption & Backup Posture" {
		t.Fatalf("unexpected DB layer summary: %+v", byKey[LayerDB])
	}
	if byKey[LayerDNS].FindingCount != 1 || byKey[LayerFiles].FindingCount != 1 || byKey[LayerFirewall].FindingCount != 1 {
		t.Fatalf("unexpected layer finding counts: dns=%d fw=%d files=%d",
			byKey[LayerDNS].FindingCount, byKey[LayerFirewall].FindingCount, byKey[LayerFiles].FindingCount)
	}

	dbPosture := BuildDBPosture(assets, findings)
	if len(dbPosture) != 4 {
		t.Fatalf("expected 4 DB posture checks, got %d", len(dbPosture))
	}
	hasCritical := false
	for _, item := range dbPosture {
		if item.Status == "critical_gap" {
			hasCritical = true
		}
	}
	if !hasCritical {
		t.Fatalf("expected critical_gap in DB posture for unauthenticated backup exposure: %+v", dbPosture)
	}

	links, chokes := BuildExposureGraph(42, assets, findings)
	if len(links) < 4 {
		t.Fatalf("expected cross-layer exposure links, got %d", len(links))
	}
	if len(chokes) < 3 {
		t.Fatalf("expected choke points across layers, got %d", len(chokes))
	}
	for _, l := range links {
		if strings.Contains(l.RiskNote, "AKIA") {
			t.Fatalf("unexpected raw secret in risk note: %s", l.RiskNote)
		}
	}
}
