// Package surface provides deterministic, read-only 5-layer infrastructure
// classification (DNS, Firewall/WAF, DB + Access/Encryption/Backup Posture,
// Process/Services, and Files/Storage/Configs) plus theoretical exposure and
// segmentation link modeling. It never performs exploitation or lateral movement.
package surface

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Layer constants aligned with the 5-layer architecture map.
const (
	LayerDNS      = "dns"
	LayerFirewall = "firewall"
	LayerDB       = "db"
	LayerProcess  = "process"
	LayerFiles    = "files"
)

// LayerOrder defines canonical display ordering.
var LayerOrder = []string{LayerDNS, LayerFirewall, LayerDB, LayerProcess, LayerFiles}

// LayerMeta holds static display titles and control descriptions per layer.
type LayerMeta struct {
	Key        string
	Title      string
	TargetBox  string
	DefaultRec string
}

// LayerCatalog defines the 5 layers, including the DB right-hand posture box.
var LayerCatalog = map[string]LayerMeta{
	LayerDNS: {
		Key:        LayerDNS,
		Title:      "NETWORK → DNS",
		TargetBox:  "DNS & Email Hygiene",
		DefaultRec: "Disable AXFR, enable DNSSEC, enforce strict SPF/DMARC (p=reject)/DKIM/CAA, and clean dangling CNAMEs.",
	},
	LayerFirewall: {
		Key:        LayerFirewall,
		Title:      "NETWORK → FIREWALL / WAF",
		TargetBox:  "Edge, TLS & Origin Isolation",
		DefaultRec: "Lock origins to CDN/WAF allowlists or mTLS, enforce TLS 1.2/1.3 + HSTS, and tighten ingress rules/CSP/CORS.",
	},
	LayerDB: {
		Key:        LayerDB,
		Title:      "NETWORK DB",
		TargetBox:  "Access, Encryption & Backup Posture",
		DefaultRec: "Isolate DB ports on private subnets, require least-privilege auth & TLS in transit, encrypt at rest, and verify immutable backups.",
	},
	LayerProcess: {
		Key:        LayerProcess,
		Title:      "NETWORK → Process",
		TargetBox:  "Runtime, API & Service Hardening",
		DefaultRec: "Patch KEV/high-EPSS CVEs promptly, disable debug/admin exposure, run non-root services, and enforce per-object authz.",
	},
	LayerFiles: {
		Key:        LayerFiles,
		Title:      "NETWORK FILES → Process",
		TargetBox:  "Storage, Configs & Secret Integrity",
		DefaultRec: "Block public storage ACLs, remove leaked configs/sourcemaps, rotate exposed secrets, and verify SBOM/supply-chain integrity.",
	},
}

// LayerSummary aggregates read-only asset & finding posture for one layer.
type LayerSummary struct {
	Key             string   `json:"key"`
	Title           string   `json:"title"`
	TargetBox       string   `json:"target_box"`
	Status          string   `json:"status"` // pass | needs_hardening | critical_gap
	AssetCount      int      `json:"asset_count"`
	FindingCount    int      `json:"finding_count"`
	HighestSeverity string   `json:"highest_severity,omitempty"`
	SampleAssets    []string `json:"sample_assets,omitempty"`
	ControlChecks   []string `json:"control_checks,omitempty"`
	Recommendation  string   `json:"recommendation"`
}

// DBPostureItem represents one read-only control check for the DB right-hand box.
type DBPostureItem struct {
	Control string `json:"control"`
	Status  string `json:"status"` // pass | attention | critical_gap | unknown
	Detail  string `json:"detail"`
}

var dbPorts = map[int]bool{
	1433: true, 1521: true, 3306: true, 5432: true, 5984: true,
	6379: true, 9042: true, 9200: true, 11211: true, 27017: true,
}

var dbKeywords = []string{
	"postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver",
	"oracle", "mongodb", "mongo", "redis", "memcached", "elasticsearch",
	"opensearch", "cassandra", "couchdb", "database", "sql injection", "sqli",
}

var dnsKeywords = []string{
	"dns", "spf", "dmarc", "dkim", "axfr", "dnssec", "caa",
	"cname", "nameserver", "mx record", "zone transfer", "subdomain takeover",
}

var firewallKeywords = []string{
	"waf", "cdn", "cloudflare", "cloudfront", "akamai", "firewall",
	"ingress", "origin", "tls", "ssl", "hsts", "cipher", "certificate",
	"cors", "csp", "x-frame", "clickjack", "security header", "mixed content",
}

var filesKeywords = []string{
	"s3", "gcs", "azure blob", "bucket", "storage", "object storage",
	".env", "secret", "credential", "api key", "private key", "backup",
	"sourcemap", "config", "dockerfile", "kubernetes", "k8s", "terraform",
	"iac", "sbom", "lockfile", "git", "ci/cd", "workflow", "file upload",
	"path traversal", "lfi", "gitleaks", "trufflehog",
}

func hasAnyKeyword(hay string, keys []string) bool {
	for _, k := range keys {
		if strings.Contains(hay, k) {
			return true
		}
	}
	return false
}

// ClassifyAssetLayers returns one or more infrastructure layers matching an asset.
func ClassifyAssetLayers(a *db.Asset) []string {
	if a == nil {
		return nil
	}
	seen := map[string]bool{}
	var layers []string
	add := func(l string) {
		if !seen[l] {
			seen[l] = true
			layers = append(layers, l)
		}
	}

	hay := strings.ToLower(strings.Join([]string{
		a.Type, a.Domain, a.RootDomain, a.URL, a.ServiceName, a.ServiceType,
		a.Category, a.PageTitle, strings.Join(a.Technologies, " "),
	}, " "))

	switch a.Type {
	case "root_domain", "subdomain":
		add(LayerDNS)
	case "ip":
		add(LayerFirewall)
		for _, p := range a.OpenPorts {
			if pv, ok := portFromMap(p); ok && dbPorts[pv] {
				add(LayerDB)
			} else {
				add(LayerProcess)
			}
		}
		if len(a.BoundDomains) > 0 {
			add(LayerDNS)
		}
	case "service":
		if a.Port != nil && dbPorts[*a.Port] || hasAnyKeyword(hay, dbKeywords) {
			add(LayerDB)
		}
		if a.ServiceType == "http" || strings.HasPrefix(strings.ToLower(a.URL), "https://") {
			add(LayerFirewall)
			add(LayerProcess)
		} else if len(layers) == 0 {
			add(LayerProcess)
		}
		if hasAnyKeyword(hay, filesKeywords) {
			add(LayerFiles)
		}
	case "app":
		add(LayerProcess)
		if hasAnyKeyword(hay, filesKeywords) {
			add(LayerFiles)
		}
	case "endpoint":
		add(LayerProcess)
		if hasAnyKeyword(hay, filesKeywords) {
			add(LayerFiles)
		}
		if hasAnyKeyword(hay, dbKeywords) {
			add(LayerDB)
		}
	default:
		add(LayerProcess)
	}

	if hasAnyKeyword(hay, firewallKeywords) {
		add(LayerFirewall)
	}
	if len(layers) == 0 {
		add(LayerProcess)
	}
	return layers
}

// ClassifyFindingLayer maps a finding to its primary infrastructure layer.
func ClassifyFindingLayer(f *db.DBFinding) string {
	if f == nil {
		return LayerProcess
	}
	hay := strings.ToLower(strings.Join([]string{
		f.VulnClass, f.Name, f.Summary, f.OWASPCategory, f.CWEID, f.Ecosystem,
	}, " "))
	switch {
	case hasAnyKeyword(hay, dbKeywords):
		return LayerDB
	case hasAnyKeyword(hay, dnsKeywords):
		return LayerDNS
	case hasAnyKeyword(hay, filesKeywords):
		return LayerFiles
	case hasAnyKeyword(hay, firewallKeywords):
		return LayerFirewall
	default:
		return LayerProcess
	}
}

func assetLabel(a *db.Asset) string {
	switch {
	case a.URL != "":
		return a.URL
	case a.Domain != "":
		return a.Domain
	case a.IP != "" && a.Port != nil:
		return fmt.Sprintf("%s:%d", a.IP, *a.Port)
	case a.IP != "":
		return a.IP
	case a.AppName != "":
		return a.AppName
	default:
		return fmt.Sprintf("%s#%d", a.Type, a.ID)
	}
}

func portFromMap(m map[string]any) (int, bool) {
	if m == nil {
		return 0, false
	}
	raw, ok := m["port"]
	if !ok {
		return 0, false
	}
	switch v := raw.(type) {
	case int:
		return v, v > 0
	case int64:
		return int(v), v > 0
	case float64:
		return int(v), v > 0
	default:
		return 0, false
	}
}

// BuildDBPosture evaluates read-only DB exposure, access, encryption & backup posture.
func BuildDBPosture(assets []*db.Asset, findings []*db.DBFinding) []DBPostureItem {
	dbAssetCount := 0
	publicDB := false
	authIssue := false
	encIssue := false
	backupIssue := false

	for _, a := range assets {
		for _, l := range ClassifyAssetLayers(a) {
			if l == LayerDB {
				dbAssetCount++
				if strings.EqualFold(a.ServiceType, "other") || a.Port != nil && dbPorts[*a.Port] {
					publicDB = true
				}
				break
			}
		}
	}
	for _, f := range findings {
		if ClassifyFindingLayer(f) != LayerDB {
			continue
		}
		hay := strings.ToLower(f.VulnClass + " " + f.Name + " " + f.Summary)
		if hasAnyKeyword(hay, []string{"unauth", "auth", "default password", "credential", "privilege", "sqli", "sql injection", "grant"}) {
			authIssue = true
		}
		if hasAnyKeyword(hay, []string{"tls", "ssl", "plaintext", "cleartext", "encrypt", "unencrypted"}) {
			encIssue = true
		}
		if hasAnyKeyword(hay, []string{"backup", "dump", "snapshot", "export", "public"}) {
			backupIssue = true
		}
	}

	items := make([]DBPostureItem, 0, 4)
	if dbAssetCount == 0 && !authIssue && !encIssue && !backupIssue {
		items = append(items, DBPostureItem{Control: "Network Isolation", Status: "unknown", Detail: "No DB services observed in authorized task scope."})
		items = append(items, DBPostureItem{Control: "Access Control & Least Privilege", Status: "unknown", Detail: "Verify DB roles, firewall ACLs, and admin auth offline."})
		items = append(items, DBPostureItem{Control: "Encryption (Transit & At Rest)", Status: "unknown", Detail: "Confirm TLS enforcement and storage/KMS encryption."})
		items = append(items, DBPostureItem{Control: "Backup & Recovery Hygiene", Status: "unknown", Detail: "Confirm immutable, encrypted off-host backups."})
		return items
	}

	netStatus := "pass"
	netDetail := "Observed DB services should remain restricted to private subnets."
	if publicDB {
		netStatus = "attention"
		netDetail = fmt.Sprintf("%d DB-layer asset(s) detected; verify ports are blocked from public ingress.", dbAssetCount)
	}
	items = append(items, DBPostureItem{Control: "Network Isolation", Status: netStatus, Detail: netDetail})

	accStatus, accDetail := "pass", "No confirmed DB auth/access-control gaps recorded."
	if authIssue {
		accStatus, accDetail = "critical_gap", "DB auth, injection, or over-broad access finding(s) recorded."
	}
	items = append(items, DBPostureItem{Control: "Access Control & Least Privilege", Status: accStatus, Detail: accDetail})

	encStatus, encDetail := "pass", "No plaintext/TLS transport findings on DB layer."
	if encIssue {
		encStatus, encDetail = "attention", "TLS or encryption-at-rest gap noted; require encrypted channels & KMS keys."
	}
	items = append(items, DBPostureItem{Control: "Encryption (Transit & At Rest)", Status: encStatus, Detail: encDetail})

	bakStatus, bakDetail := "unknown", "Verify backup access controls, retention, and restore drills."
	if backupIssue {
		bakStatus, bakDetail = "critical_gap", "Potential DB dump/backup exposure detected; restrict storage & rotate creds."
	}
	items = append(items, DBPostureItem{Control: "Backup & Recovery Hygiene", Status: bakStatus, Detail: bakDetail})
	return items
}

// BuildLayerSummaries aggregates assets and findings across all 5 canonical layers.
func BuildLayerSummaries(assets []*db.Asset, findings []*db.DBFinding) []LayerSummary {
	byKey := make(map[string]*LayerSummary, len(LayerOrder))
	hiRank := make(map[string]int, len(LayerOrder))

	for _, k := range LayerOrder {
		meta := LayerCatalog[k]
		byKey[k] = &LayerSummary{
			Key:            k,
			Title:          meta.Title,
			TargetBox:      meta.TargetBox,
			Status:         "pass",
			Recommendation: meta.DefaultRec,
		}
	}

	for _, a := range assets {
		for _, k := range ClassifyAssetLayers(a) {
			s := byKey[k]
			s.AssetCount++
			if len(s.SampleAssets) < 5 {
				s.SampleAssets = append(s.SampleAssets, assetLabel(a))
			}
		}
	}

	for _, f := range findings {
		k := ClassifyFindingLayer(f)
		s := byKey[k]
		s.FindingCount++
		r := db.SeverityRank(f.Severity)
		if r > hiRank[k] {
			hiRank[k] = r
			s.HighestSeverity = strings.ToLower(f.Severity)
		}
	}

	out := make([]LayerSummary, 0, len(LayerOrder))
	for _, k := range LayerOrder {
		s := byKey[k]
		switch {
		case hiRank[k] >= 3:
			s.Status = "critical_gap"
		case hiRank[k] > 0:
			s.Status = "needs_hardening"
		default:
			s.Status = "pass"
		}
		if k == LayerDB {
			s.ControlChecks = []string{
				"Private subnet / zero public ingress",
				"Least-privilege DB RBAC & MFA for admin",
				"TLS in transit & encryption at rest",
				"Immutable encrypted backups & restore tests",
			}
		}
		out = append(out, *s)
	}
	return out
}
