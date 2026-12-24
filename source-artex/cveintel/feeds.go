package cveintel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

const (
	defaultMaxBodyBytes = 25 * 1024 * 1024
	defaultCacheTTL     = 24 * time.Hour
)

var cveIDRegex = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

// ExtractCVEIDs returns sorted, unique uppercase CVE IDs found in text.
func ExtractCVEIDs(text string) []string {
	matches := cveIDRegex.FindAllString(text, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		id := strings.ToUpper(m)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// Config configures the multi-source CVE Intelligence Service.
type Config struct {
	Online      bool
	CacheTTL    time.Duration
	NVDAPIKey   string
	GitHubToken string
	NVDBaseURL  string
	CVEOrgBase  string
	KEVURL      string
	OSVBaseURL  string
	GHSABaseURL string
	EPSSBaseURL string
	HTTPClient  *http.Client
	RefsPath    string // optional path to wordlists/cve-references.json
}

// DefaultConfig loads settings from environment variables with safe defaults.
func DefaultConfig() Config {
	online := true
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_CVE_INTEL_ONLINE"))) {
	case "0", "false", "off", "no":
		online = false
	}
	ttl := defaultCacheTTL
	if raw := strings.TrimSpace(os.Getenv("ARTEX_CVE_CACHE_TTL_HOURS")); raw != "" {
		var h int
		if _, err := fmt.Sscanf(raw, "%d", &h); err == nil && h > 0 && h <= 720 {
			ttl = time.Duration(h) * time.Hour
		}
	}
	refs := "/opt/wordlists/cve-references.json"
	if wd := strings.TrimSpace(os.Getenv("WORDLISTS_DIR")); wd != "" {
		refs = wd + "/cve-references.json"
	}
	return Config{
		Online:      online,
		CacheTTL:    ttl,
		NVDAPIKey:   strings.TrimSpace(os.Getenv("NVD_API_KEY")),
		GitHubToken: strings.TrimSpace(os.Getenv("GITHUB_TOKEN")),
		NVDBaseURL:  "https://services.nvd.nist.gov/rest/json/cves/2.0",
		CVEOrgBase:  "https://cveawg.mitre.org/api/cve",
		KEVURL:      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		OSVBaseURL:  "https://api.osv.dev/v1",
		GHSABaseURL: "https://api.github.com/advisories",
		EPSSBaseURL: "https://api.first.org/data/v1/epss",
		RefsPath:    refs,
	}
}

type rateGate struct {
	mu      sync.Mutex
	minStep time.Duration
	last    time.Time
}

func (g *rateGate) wait(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.minStep <= 0 {
		return nil
	}
	if !g.last.IsZero() {
		if d := g.minStep - time.Since(g.last); d > 0 {
			t := time.NewTimer(d)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
	}
	g.last = time.Now()
	return nil
}

// Service orchestrates cache-first CVE research across NVD, CVE.org, CISA KEV,
// OSV.dev, GitHub Security Advisories, and FIRST EPSS.
type Service struct {
	cfg     Config
	pg      *db.DB
	client  *http.Client
	nvdGate *rateGate
	ghGate  *rateGate
}

// NewService constructs a CVE Intelligence Service. pg may be nil in unit tests.
func NewService(pg *db.DB, cfg Config) *Service {
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = defaultCacheTTL
	}
	if cfg.NVDBaseURL == "" {
		cfg.NVDBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	if cfg.CVEOrgBase == "" {
		cfg.CVEOrgBase = "https://cveawg.mitre.org/api/cve"
	}
	if cfg.KEVURL == "" {
		cfg.KEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	}
	if cfg.OSVBaseURL == "" {
		cfg.OSVBaseURL = "https://api.osv.dev/v1"
	}
	if cfg.GHSABaseURL == "" {
		cfg.GHSABaseURL = "https://api.github.com/advisories"
	}
	if cfg.EPSSBaseURL == "" {
		cfg.EPSSBaseURL = "https://api.first.org/data/v1/epss"
	}
	client := cfg.HTTPClient
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		for _, envKey := range []string{"ARTEX_LLM_PROXY", "HTTPS_PROXY", "https_proxy"} {
			if raw := strings.TrimSpace(os.Getenv(envKey)); raw != "" {
				if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
					tr.Proxy = http.ProxyURL(u)
					break
				}
			}
		}
		client = &http.Client{Timeout: 15 * time.Second, Transport: tr}
	}
	nvdStep := 6 * time.Second
	if cfg.NVDAPIKey != "" {
		nvdStep = 650 * time.Millisecond
	}
	ghStep := 1 * time.Second
	if cfg.GitHubToken != "" {
		ghStep = 200 * time.Millisecond
	}
	return &Service{
		cfg:     cfg,
		pg:      pg,
		client:  client,
		nvdGate: &rateGate{minStep: nvdStep},
		ghGate:  &rateGate{minStep: ghStep},
	}
}

// Online reports whether live outbound advisory lookups are enabled.
func (s *Service) Online() bool { return s != nil && s.cfg.Online }

func (s *Service) doGet(ctx context.Context, rawURL string, headers map[string]string, gate *rateGate) ([]byte, string, int, error) {
	if gate != nil {
		if err := gate.wait(ctx); err != nil {
			return nil, "", 0, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("User-Agent", "ARTEX-CVEIntel/1.0 (+authorized-defensive)")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, resp.Header.Get("ETag"), resp.StatusCode, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, defaultMaxBodyBytes+1))
	if err != nil {
		return nil, "", resp.StatusCode, err
	}
	if len(body) > defaultMaxBodyBytes {
		return nil, "", resp.StatusCode, errors.New("upstream response exceeded 25MB cap")
	}
	if resp.StatusCode >= 400 {
		return nil, "", resp.StatusCode, fmt.Errorf("upstream HTTP %d from %s", resp.StatusCode, req.URL.Host)
	}
	return body, resp.Header.Get("ETag"), resp.StatusCode, nil
}

func (s *Service) doPostJSON(ctx context.Context, rawURL string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ARTEX-CVEIntel/1.0 (+authorized-defensive)")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, defaultMaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > defaultMaxBodyBytes {
		return nil, errors.New("upstream response exceeded 25MB cap")
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("upstream HTTP %d from %s", resp.StatusCode, req.URL.Host)
	}
	return body, nil
}

// MergeEntries combines partial intelligence records from multiple sources cleanly.
func MergeEntries(base *IntelEntry, other *IntelEntry) *IntelEntry {
	if base == nil {
		if other == nil {
			return nil
		}
		cp := *other
		return &cp
	}
	if other == nil {
		return base
	}
	if base.CVEID == "" {
		base.CVEID = strings.ToUpper(other.CVEID)
	}
	if other.State != "" && (base.State == "" || base.State == "PUBLISHED") {
		base.State = other.State
	}
	if base.Title == "" && other.Title != "" {
		base.Title = other.Title
	}
	if len(other.Description) > len(base.Description) {
		base.Description = other.Description
	}
	base.CWEIDs = uniqStrings(append(base.CWEIDs, other.CWEIDs...))
	base.CPEURIs = uniqStrings(append(base.CPEURIs, other.CPEURIs...))
	base.Ecosystems = uniqStrings(append(base.Ecosystems, other.Ecosystems...))
	base.FixedVersions = uniqStrings(append(base.FixedVersions, other.FixedVersions...))
	base.Sources = uniqStrings(append(base.Sources, other.Sources...))
	if base.CVSSV31Vector == "" && other.CVSSV31Vector != "" {
		base.CVSSV31Vector = other.CVSSV31Vector
	}
	if other.CVSSV31Score > 0 && base.CVSSV31Score == 0 {
		base.CVSSV31Score = other.CVSSV31Score
	}
	if base.CVSSV4Vector == "" && other.CVSSV4Vector != "" {
		base.CVSSV4Vector = other.CVSSV4Vector
	}
	if other.CVSSV4Score > 0 && base.CVSSV4Score == 0 {
		base.CVSSV4Score = other.CVSSV4Score
	}
	if other.EPSSScore > 0 {
		base.EPSSScore = other.EPSSScore
		base.EPSSPercentile = other.EPSSPercentile
	}
	if other.IsKEV {
		base.IsKEV = true
		if other.KEVDateAdded != nil {
			base.KEVDateAdded = other.KEVDateAdded
		}
		if other.KEVDueDate != nil {
			base.KEVDueDate = other.KEVDueDate
		}
		if other.KEVRansomware != "" {
			base.KEVRansomware = other.KEVRansomware
		}
		if other.KEVAction != "" {
			base.KEVAction = other.KEVAction
		}
	}
	base.AffectedRanges = append(base.AffectedRanges, other.AffectedRanges...)
	base.References = dedupRefs(append(base.References, other.References...))
	if base.PublishedAt == nil {
		base.PublishedAt = other.PublishedAt
	}
	if base.ModifiedAt == nil {
		base.ModifiedAt = other.ModifiedAt
	}
	bestScore := base.CVSSV4Score
	if bestScore == 0 {
		bestScore = base.CVSSV31Score
	}
	base.ZeroDayRisk = len(base.FixedVersions) == 0 && (base.IsKEV || bestScore >= 7.0)
	base.Description = guard.RedactSecrets(base.Description)
	base.Title = guard.RedactSecrets(base.Title)
	return base
}

func uniqStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		k := strings.ToLower(s)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}

func dedupRefs(in []RefLink) []RefLink {
	seen := map[string]bool{}
	out := make([]RefLink, 0, len(in))
	for _, r := range in {
		u := strings.TrimSpace(r.URL)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, r)
	}
	return out
}

// ToDBRecord converts an IntelEntry to db.CVEIntelRecord.
func (e *IntelEntry) ToDBRecord(ttl time.Duration) db.CVEIntelRecord {
	if ttl <= 0 {
		ttl = defaultCacheTTL
	}
	return db.CVEIntelRecord{
		CVEID:          strings.ToUpper(e.CVEID),
		State:          e.State,
		Title:          guard.RedactSecrets(e.Title),
		Description:    guard.RedactSecrets(e.Description),
		CWEIDs:         e.CWEIDs,
		CPEURIs:        e.CPEURIs,
		Ecosystems:     e.Ecosystems,
		CVSSV31Vector:  e.CVSSV31Vector,
		CVSSV31Score:   e.CVSSV31Score,
		CVSSV4Vector:   e.CVSSV4Vector,
		CVSSV4Score:    e.CVSSV4Score,
		EPSSScore:      e.EPSSScore,
		EPSSPercentile: e.EPSSPercentile,
		IsKEV:          e.IsKEV,
		KEVDateAdded:   e.KEVDateAdded,
		KEVDueDate:     e.KEVDueDate,
		KEVRansomware:  e.KEVRansomware,
		KEVAction:      e.KEVAction,
		AffectedRanges: RawJSON(e.AffectedRanges, "[]"),
		FixedVersions:  RawJSON(e.FixedVersions, "[]"),
		References:     RawJSON(e.References, "[]"),
		Sources:        e.Sources,
		PublishedAt:    e.PublishedAt,
		ModifiedAt:     e.ModifiedAt,
		RawMeta:        RawJSON(map[string]any{"zero_day_risk": e.ZeroDayRisk}, "{}"),
		ExpiresAt:      time.Now().UTC().Add(ttl),
	}
}

// FromDBRecord converts a cached db.CVEIntelRecord into IntelEntry.
func FromDBRecord(r *db.CVEIntelRecord) *IntelEntry {
	if r == nil {
		return nil
	}
	e := &IntelEntry{
		CVEID:          r.CVEID,
		State:          r.State,
		Title:          r.Title,
		Description:    r.Description,
		CWEIDs:         append([]string(nil), r.CWEIDs...),
		CPEURIs:        append([]string(nil), r.CPEURIs...),
		Ecosystems:     append([]string(nil), r.Ecosystems...),
		CVSSV31Vector:  r.CVSSV31Vector,
		CVSSV31Score:   r.CVSSV31Score,
		CVSSV4Vector:   r.CVSSV4Vector,
		CVSSV4Score:    r.CVSSV4Score,
		EPSSScore:      r.EPSSScore,
		EPSSPercentile: r.EPSSPercentile,
		IsKEV:          r.IsKEV,
		KEVDateAdded:   r.KEVDateAdded,
		KEVDueDate:     r.KEVDueDate,
		KEVRansomware:  r.KEVRansomware,
		KEVAction:      r.KEVAction,
		Sources:        append([]string(nil), r.Sources...),
		PublishedAt:    r.PublishedAt,
		ModifiedAt:     r.ModifiedAt,
	}
	_ = json.Unmarshal(r.AffectedRanges, &e.AffectedRanges)
	_ = json.Unmarshal(r.FixedVersions, &e.FixedVersions)
	_ = json.Unmarshal(r.References, &e.References)
	best := e.CVSSV4Score
	if best == 0 {
		best = e.CVSSV31Score
	}
	e.ZeroDayRisk = len(e.FixedVersions) == 0 && (e.IsKEV || best >= 7.0)
	return e
}

// LookupCVE returns a correlated CVE intelligence record using cache-first lookup
// across NVD, CVE.org, GHSA, EPSS, and cached CISA KEV status.
func (s *Service) LookupCVE(ctx context.Context, cveID string, forceRefresh bool) (*IntelEntry, []string, error) {
	id := strings.ToUpper(strings.TrimSpace(cveID))
	if !cveIDRegex.MatchString(id) {
		return nil, nil, fmt.Errorf("invalid CVE identifier %q", cveID)
	}
	var warnings []string
	var cached *IntelEntry
	if s.pg != nil {
		if rec, err := s.pg.GetCVEIntel(id); err == nil && rec != nil {
			cached = FromDBRecord(rec)
			if !forceRefresh && time.Now().Before(rec.ExpiresAt) && len(rec.Sources) >= 2 {
				return cached, nil, nil
			}
		}
	}
	if !s.cfg.Online {
		if cached != nil {
			warnings = append(warnings, "offline mode: returning cached CVE record")
			return cached, warnings, nil
		}
		return nil, nil, fmt.Errorf("offline mode: %s not found in local cache", id)
	}

	merged := cached
	if nvd, err := s.FetchNVD(ctx, id); err == nil {
		merged = MergeEntries(merged, nvd)
	} else {
		warnings = append(warnings, "nvd: "+err.Error())
	}
	if cveOrg, err := s.FetchCVEOrg(ctx, id); err == nil {
		merged = MergeEntries(merged, cveOrg)
	} else {
		warnings = append(warnings, "cveorg: "+err.Error())
	}
	if ghsa, err := s.FetchGHSA(ctx, id); err == nil {
		merged = MergeEntries(merged, ghsa)
	} else {
		warnings = append(warnings, "ghsa: "+err.Error())
	}
	if epssMap, err := s.FetchEPSS(ctx, []string{id}); err == nil {
		if ep, ok := epssMap[id]; ok {
			merged = MergeEntries(merged, ep)
		}
	} else {
		warnings = append(warnings, "epss: "+err.Error())
	}
	if merged == nil {
		return nil, warnings, fmt.Errorf("no upstream source returned data for %s", id)
	}
	if s.pg != nil {
		if err := s.pg.UpsertCVEIntel(merged.ToDBRecord(s.cfg.CacheTTL)); err != nil {
			warnings = append(warnings, "cache write: "+err.Error())
		}
	}
	return merged, warnings, nil
}

// FetchNVD fetches one CVE record from NVD REST API v2.0.
func (s *Service) FetchNVD(ctx context.Context, cveID string) (*IntelEntry, error) {
	u := s.cfg.NVDBaseURL + "?cveId=" + url.QueryEscape(strings.ToUpper(cveID))
	headers := map[string]string{}
	if s.cfg.NVDAPIKey != "" {
		headers["apiKey"] = s.cfg.NVDAPIKey
	}
	body, _, _, err := s.doGet(ctx, u, headers, s.nvdGate)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				VulnStatus   string `json:"vulnStatus"`
				Published    string `json:"published"`
				LastModified string `json:"lastModified"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					V31 []struct {
						CVSSData struct {
							VectorString string  `json:"vectorString"`
							BaseScore    float64 `json:"baseScore"`
						} `json:"cvssData"`
					} `json:"cvssMetricV31"`
					V40 []struct {
						CVSSData struct {
							VectorString string  `json:"vectorString"`
							BaseScore    float64 `json:"baseScore"`
						} `json:"cvssData"`
					} `json:"cvssMetricV40"`
				} `json:"metrics"`
				Weaknesses []struct {
					Description []struct {
						Value string `json:"value"`
					} `json:"description"`
				} `json:"weaknesses"`
				Configurations []struct {
					Nodes []struct {
						CPEMatch []struct {
							Criteria              string `json:"criteria"`
							VersionStartIncluding string `json:"versionStartIncluding"`
							VersionEndExcluding   string `json:"versionEndExcluding"`
							VersionEndIncluding   string `json:"versionEndIncluding"`
						} `json:"cpeMatch"`
					} `json:"nodes"`
				} `json:"configurations"`
				References []struct {
					URL    string   `json:"url"`
					Source string   `json:"source"`
					Tags   []string `json:"tags"`
				} `json:"references"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, errors.New("not found in NVD")
	}
	c := doc.Vulnerabilities[0].CVE
	e := &IntelEntry{
		CVEID:   strings.ToUpper(c.ID),
		State:   c.VulnStatus,
		Sources: []string{"nvd"},
	}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			e.Description = d.Value
			break
		}
	}
	if len(c.Metrics.V31) > 0 {
		e.CVSSV31Vector = c.Metrics.V31[0].CVSSData.VectorString
		e.CVSSV31Score = c.Metrics.V31[0].CVSSData.BaseScore
	}
	if len(c.Metrics.V40) > 0 {
		e.CVSSV4Vector = c.Metrics.V40[0].CVSSData.VectorString
		e.CVSSV4Score = c.Metrics.V40[0].CVSSData.BaseScore
	}
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(strings.ToUpper(d.Value), "CWE-") {
				e.CWEIDs = append(e.CWEIDs, strings.ToUpper(d.Value))
			}
		}
	}
	for _, cfg := range c.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if m.Criteria != "" {
					e.CPEURIs = append(e.CPEURIs, m.Criteria)
				}
				if m.VersionEndExcluding != "" || m.VersionStartIncluding != "" || m.VersionEndIncluding != "" {
					e.AffectedRanges = append(e.AffectedRanges, AffectedRange{
						CPE:        m.Criteria,
						Introduced: m.VersionStartIncluding,
						Fixed:      m.VersionEndExcluding,
						LastAff:    m.VersionEndIncluding,
					})
					if m.VersionEndExcluding != "" {
						e.FixedVersions = append(e.FixedVersions, m.VersionEndExcluding)
					}
				}
			}
		}
	}
	for _, r := range c.References {
		typ := ""
		if len(r.Tags) > 0 {
			typ = strings.Join(r.Tags, ",")
		}
		e.References = append(e.References, RefLink{URL: r.URL, Source: r.Source, Type: typ})
	}
	e.PublishedAt = parseFlexibleTime(c.Published)
	e.ModifiedAt = parseFlexibleTime(c.LastModified)
	return e, nil
}

// FetchCVEOrg fetches the official MITRE CVE Services AWG record.
func (s *Service) FetchCVEOrg(ctx context.Context, cveID string) (*IntelEntry, error) {
	u := strings.TrimRight(s.cfg.CVEOrgBase, "/") + "/" + url.PathEscape(strings.ToUpper(cveID))
	body, _, _, err := s.doGet(ctx, u, nil, nil)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Metadata struct {
			CVEID         string `json:"cveId"`
			State         string `json:"state"`
			DatePublished string `json:"datePublished"`
			DateUpdated   string `json:"dateUpdated"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA struct {
				Title        string `json:"title"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics []struct {
					CVSSV31 *struct {
						VectorString string  `json:"vectorString"`
						BaseScore    float64 `json:"baseScore"`
					} `json:"cvssV3_1"`
					CVSSV40 *struct {
						VectorString string  `json:"vectorString"`
						BaseScore    float64 `json:"baseScore"`
					} `json:"cvssV4_0"`
				} `json:"metrics"`
				ProblemTypes []struct {
					Descriptions []struct {
						CWEID string `json:"cweId"`
					} `json:"descriptions"`
				} `json:"problemTypes"`
				Affected []struct {
					Vendor   string `json:"vendor"`
					Product  string `json:"product"`
					Versions []struct {
						Version  string `json:"version"`
						Status   string `json:"status"`
						LessThan string `json:"lessThan"`
					} `json:"versions"`
				} `json:"affected"`
				References []struct {
					URL string `json:"url"`
				} `json:"references"`
			} `json:"cna"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	cna := doc.Containers.CNA
	e := &IntelEntry{
		CVEID:       strings.ToUpper(doc.Metadata.CVEID),
		State:       doc.Metadata.State,
		Title:       cna.Title,
		Sources:     []string{"cveorg"},
		PublishedAt: parseFlexibleTime(doc.Metadata.DatePublished),
		ModifiedAt:  parseFlexibleTime(doc.Metadata.DateUpdated),
	}
	for _, d := range cna.Descriptions {
		if strings.HasPrefix(strings.ToLower(d.Lang), "en") {
			e.Description = d.Value
			break
		}
	}
	for _, m := range cna.Metrics {
		if m.CVSSV31 != nil && e.CVSSV31Vector == "" {
			e.CVSSV31Vector = m.CVSSV31.VectorString
			e.CVSSV31Score = m.CVSSV31.BaseScore
		}
		if m.CVSSV40 != nil && e.CVSSV4Vector == "" {
			e.CVSSV4Vector = m.CVSSV40.VectorString
			e.CVSSV4Score = m.CVSSV40.BaseScore
		}
	}
	for _, pt := range cna.ProblemTypes {
		for _, d := range pt.Descriptions {
			if strings.HasPrefix(strings.ToUpper(d.CWEID), "CWE-") {
				e.CWEIDs = append(e.CWEIDs, strings.ToUpper(d.CWEID))
			}
		}
	}
	for _, a := range cna.Affected {
		for _, v := range a.Versions {
			if v.LessThan != "" {
				e.AffectedRanges = append(e.AffectedRanges, AffectedRange{
					Package:    a.Vendor + "/" + a.Product,
					Introduced: v.Version,
					Fixed:      v.LessThan,
				})
				e.FixedVersions = append(e.FixedVersions, v.LessThan)
			}
		}
	}
	for _, r := range cna.References {
		e.References = append(e.References, RefLink{URL: r.URL, Source: "cveorg"})
	}
	return e, nil
}

// FetchGHSA fetches GitHub Security Advisories matching cveID.
func (s *Service) FetchGHSA(ctx context.Context, cveID string) (*IntelEntry, error) {
	u := s.cfg.GHSABaseURL + "?cve_id=" + url.QueryEscape(strings.ToUpper(cveID))
	headers := map[string]string{"Accept": "application/vnd.github+json"}
	if s.cfg.GitHubToken != "" {
		headers["Authorization"] = "Bearer " + s.cfg.GitHubToken
	}
	body, _, _, err := s.doGet(ctx, u, headers, s.ghGate)
	if err != nil {
		return nil, err
	}
	var items []struct {
		GHSAID      string `json:"ghsa_id"`
		CVEID       string `json:"cve_id"`
		Summary     string `json:"summary"`
		Description string `json:"description"`
		HTMLURL     string `json:"html_url"`
		CVSS        struct {
			VectorString string  `json:"vector_string"`
			Score        float64 `json:"score"`
		} `json:"cvss"`
		CVSSSeverities struct {
			V3 struct {
				VectorString string  `json:"vector_string"`
				Score        float64 `json:"score"`
			} `json:"cvss_v3"`
			V4 struct {
				VectorString string  `json:"vector_string"`
				Score        float64 `json:"score"`
			} `json:"cvss_v4"`
		} `json:"cvss_severities"`
		CWEs []struct {
			CWEID string `json:"cwe_id"`
		} `json:"cwes"`
		Vulnerabilities []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			VulnerableVersionRange string `json:"vulnerable_version_range"`
			FirstPatchedVersion    string `json:"first_patched_version"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, errors.New("no GHSA advisory found")
	}
	it := items[0]
	e := &IntelEntry{
		CVEID:       strings.ToUpper(cveID),
		Title:       it.Summary,
		Description: it.Description,
		Sources:     []string{"ghsa"},
		References:  []RefLink{{URL: it.HTMLURL, Source: "ghsa", Type: "advisory"}},
	}
	if it.CVSSSeverities.V3.VectorString != "" {
		e.CVSSV31Vector = it.CVSSSeverities.V3.VectorString
		e.CVSSV31Score = it.CVSSSeverities.V3.Score
	} else if it.CVSS.VectorString != "" && strings.HasPrefix(it.CVSS.VectorString, "CVSS:3.") {
		e.CVSSV31Vector = it.CVSS.VectorString
		e.CVSSV31Score = it.CVSS.Score
	}
	if it.CVSSSeverities.V4.VectorString != "" {
		e.CVSSV4Vector = it.CVSSSeverities.V4.VectorString
		e.CVSSV4Score = it.CVSSSeverities.V4.Score
	}
	for _, c := range it.CWEs {
		e.CWEIDs = append(e.CWEIDs, strings.ToUpper(c.CWEID))
	}
	for _, v := range it.Vulnerabilities {
		eco := NormalizeEcosystem(v.Package.Ecosystem)
		if eco != "" {
			e.Ecosystems = append(e.Ecosystems, eco)
		}
		if v.FirstPatchedVersion != "" {
			e.FixedVersions = append(e.FixedVersions, v.FirstPatchedVersion)
		}
		e.AffectedRanges = append(e.AffectedRanges, AffectedRange{
			Ecosystem: eco,
			Package:   v.Package.Name,
			Fixed:     v.FirstPatchedVersion,
			Raw:       v.VulnerableVersionRange,
		})
	}
	return e, nil
}

// FetchEPSS batch-queries FIRST EPSS scores (max 100 CVE IDs per call).
func (s *Service) FetchEPSS(ctx context.Context, cveIDs []string) (map[string]*IntelEntry, error) {
	clean := uniqStrings(cveIDs)
	if len(clean) == 0 {
		return map[string]*IntelEntry{}, nil
	}
	out := make(map[string]*IntelEntry, len(clean))
	for i := 0; i < len(clean); i += 100 {
		end := i + 100
		if end > len(clean) {
			end = len(clean)
		}
		u := s.cfg.EPSSBaseURL + "?cve=" + url.QueryEscape(strings.Join(clean[i:end], ","))
		body, _, _, err := s.doGet(ctx, u, nil, nil)
		if err != nil {
			return out, err
		}
		var doc struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return out, err
		}
		for _, d := range doc.Data {
			var score, pct float64
			_, _ = fmt.Sscanf(d.EPSS, "%f", &score)
			_, _ = fmt.Sscanf(d.Percentile, "%f", &pct)
			id := strings.ToUpper(d.CVE)
			out[id] = &IntelEntry{
				CVEID:          id,
				EPSSScore:      score,
				EPSSPercentile: pct,
				Sources:        []string{"epss"},
			}
		}
	}
	return out, nil
}

// QueryOSV queries OSV.dev by ecosystem/package/version (or PURL).
func (s *Service) QueryOSV(ctx context.Context, ecosystem, pkgName, version, purl string) ([]*IntelEntry, error) {
	if !s.cfg.Online {
		return nil, errors.New("offline mode: OSV.dev live query disabled")
	}
	payload := map[string]any{}
	if strings.TrimSpace(purl) != "" {
		payload["package"] = map[string]string{"purl": strings.TrimSpace(purl)}
	} else {
		payload["package"] = map[string]string{
			"ecosystem": NormalizeEcosystem(ecosystem),
			"name":      strings.TrimSpace(pkgName),
		}
		if strings.TrimSpace(version) != "" {
			payload["version"] = strings.TrimSpace(version)
		}
	}
	body, err := s.doPostJSON(ctx, strings.TrimRight(s.cfg.OSVBaseURL, "/")+"/query", payload)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Vulns []osvVuln `json:"vulns"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := make([]*IntelEntry, 0, len(doc.Vulns))
	for _, v := range doc.Vulns {
		e := parseOSVVuln(v)
		if e != nil {
			out = append(out, e)
			if s.pg != nil {
				_ = s.pg.UpsertCVEIntel(e.ToDBRecord(s.cfg.CacheTTL))
			}
		}
	}
	return out, nil
}

type osvVuln struct {
	ID         string   `json:"id"`
	Aliases    []string `json:"aliases"`
	Summary    string   `json:"summary"`
	Details    string   `json:"details"`
	Published  string   `json:"published"`
	Modified   string   `json:"modified"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	DatabaseSpecific struct {
		CWEIDs []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

func parseOSVVuln(v osvVuln) *IntelEntry {
	id := strings.ToUpper(v.ID)
	for _, a := range v.Aliases {
		if strings.HasPrefix(strings.ToUpper(a), "CVE-") {
			id = strings.ToUpper(a)
			break
		}
	}
	if id == "" {
		return nil
	}
	e := &IntelEntry{
		CVEID:       id,
		Title:       v.Summary,
		Description: v.Details,
		CWEIDs:      v.DatabaseSpecific.CWEIDs,
		Sources:     []string{"osv"},
		PublishedAt: parseFlexibleTime(v.Published),
		ModifiedAt:  parseFlexibleTime(v.Modified),
	}
	for _, sev := range v.Severity {
		if strings.HasPrefix(sev.Score, "CVSS:3.") {
			if r, err := ParseCVSS(sev.Score, 0); err == nil {
				e.CVSSV31Vector = sev.Score
				e.CVSSV31Score = r.Score
			}
		} else if strings.HasPrefix(sev.Score, "CVSS:4.0") {
			e.CVSSV4Vector = sev.Score
		}
	}
	for _, a := range v.Affected {
		eco := NormalizeEcosystem(a.Package.Ecosystem)
		if eco != "" {
			e.Ecosystems = append(e.Ecosystems, eco)
		}
		for _, rng := range a.Ranges {
			var ar AffectedRange
			ar.Ecosystem = eco
			ar.Package = a.Package.Name
			for _, ev := range rng.Events {
				if ev.Introduced != "" {
					ar.Introduced = ev.Introduced
				}
				if ev.Fixed != "" {
					ar.Fixed = ev.Fixed
					e.FixedVersions = append(e.FixedVersions, ev.Fixed)
				}
				if ev.LastAffected != "" {
					ar.LastAff = ev.LastAffected
				}
			}
			e.AffectedRanges = append(e.AffectedRanges, ar)
		}
	}
	for _, r := range v.References {
		e.References = append(e.References, RefLink{URL: r.URL, Source: "osv", Type: r.Type})
	}
	e.FixedVersions = uniqStrings(e.FixedVersions)
	e.Ecosystems = uniqStrings(e.Ecosystems)
	return e
}

// SyncKEV downloads and caches the official CISA Known Exploited Vulnerabilities catalog.
func (s *Service) SyncKEV(ctx context.Context) (int, error) {
	if !s.cfg.Online {
		return 0, errors.New("offline mode: CISA KEV sync disabled")
	}
	var runID int64
	headers := map[string]string{}
	if s.pg != nil {
		runID, _ = s.pg.StartCVESyncRun("kev")
		if et := s.pg.LatestETag("kev"); et != "" {
			headers["If-None-Match"] = et
		}
	}
	body, etag, status, err := s.doGet(ctx, s.cfg.KEVURL, headers, nil)
	if err != nil {
		if s.pg != nil && runID > 0 {
			_ = s.pg.FinishCVESyncRun(runID, "failed", 0, "", err.Error())
		}
		return 0, err
	}
	if status == http.StatusNotModified {
		if s.pg != nil && runID > 0 {
			_ = s.pg.FinishCVESyncRun(runID, "completed", 0, etag, "")
		}
		return 0, nil
	}
	count, err := s.ImportKEVBytes(body)
	if s.pg != nil && runID > 0 {
		st := "completed"
		msg := ""
		if err != nil {
			st = "failed"
			msg = err.Error()
		}
		_ = s.pg.FinishCVESyncRun(runID, st, count, etag, msg)
	}
	return count, err
}

// ImportKEVBytes parses and persists a CISA KEV JSON payload (online or air-gapped).
func (s *Service) ImportKEVBytes(data []byte) (int, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVEID                      string `json:"cveID"`
			VendorProject              string `json:"vendorProject"`
			Product                    string `json:"product"`
			VulnerabilityName          string `json:"vulnerabilityName"`
			DateAdded                  string `json:"dateAdded"`
			ShortDescription           string `json:"shortDescription"`
			RequiredAction             string `json:"requiredAction"`
			DueDate                    string `json:"dueDate"`
			KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
			CWEs                       []string `json:"cwes"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0, fmt.Errorf("parse KEV JSON: %w", err)
	}
	count := 0
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if id == "" {
			continue
		}
		e := IntelEntry{
			CVEID:         id,
			State:         "PUBLISHED",
			Title:         v.VulnerabilityName,
			Description:   v.ShortDescription,
			CWEIDs:        v.CWEs,
			IsKEV:         true,
			KEVDateAdded:  parseFlexibleTime(v.DateAdded),
			KEVDueDate:    parseFlexibleTime(v.DueDate),
			KEVRansomware: v.KnownRansomwareCampaignUse,
			KEVAction:     v.RequiredAction,
			Sources:       []string{"cisa_kev"},
		}
		if s.pg != nil {
			if err := s.pg.UpsertCVEIntel(e.ToDBRecord(7 * 24 * time.Hour)); err != nil {
				return count, err
			}
		}
		count++
	}
	return count, nil
}

// ImportSnapshotBytes imports an air-gapped JSON array of IntelEntry records.
func (s *Service) ImportSnapshotBytes(data []byte) (int, error) {
	var entries []IntelEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return 0, fmt.Errorf("parse CVE snapshot: %w", err)
	}
	count := 0
	for _, e := range entries {
		if strings.TrimSpace(e.CVEID) == "" {
			continue
		}
		if len(e.Sources) == 0 {
			e.Sources = []string{"import"}
		}
		if s.pg != nil {
			if err := s.pg.UpsertCVEIntel(e.ToDBRecord(30 * 24 * time.Hour)); err != nil {
				return count, err
			}
		}
		count++
	}
	return count, nil
}

func parseFlexibleTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000",
		"2006-01-02T15:04:05",
		"2006-01-02",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}
