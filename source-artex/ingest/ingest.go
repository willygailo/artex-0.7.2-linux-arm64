package ingest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/guard"
)

// DefaultMaxFileBytes caps ingested scanner outputs so oversized dumps cannot OOM the process.
const DefaultMaxFileBytes = 25 * 1024 * 1024

// SupportedFormats lists all canonical format identifiers accepted by ParseFile.
var SupportedFormats = []string{
	"nuclei-jsonl",
	"ffuf-json",
	"httpx-jsonl",
	"nmap-xml",
	"subfinder-jsonl",
	"dnsx-jsonl",
	"trivy-json",
	"syft-cyclonedx",
	"spdx-json",
	"osv-scanner-json",
	"grype-json",
	"npm-audit-json",
	"pip-audit-json",
	"composer-audit-json",
	"govulncheck-json",
	"checkov-json",
	"gitleaks-json",
	"semgrep-json",
	"sarif",
}

// ComponentCandidate is a normalized software/OS/library/container/firmware item
// extracted from SBOMs or scan outputs (features 04, 15-17, 85-99).
type ComponentCandidate struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl,omitempty"`
	CPE       string `json:"cpe,omitempty"`
	PkgType   string `json:"pkg_type,omitempty"`
	License   string `json:"license,omitempty"`
}

// CVECandidate captures structured vulnerability intel extracted by scanners.
type CVECandidate struct {
	ID               string   `json:"id"`
	PkgName          string   `json:"pkg_name,omitempty"`
	Ecosystem        string   `json:"ecosystem,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty"`
	FixedVersion     string   `json:"fixed_version,omitempty"`
	Severity         string   `json:"severity,omitempty"`
	CVSSScore        float64  `json:"cvss_score,omitempty"`
	CVSSVector       string   `json:"cvss_vector,omitempty"`
	CWEIDs           []string `json:"cwe_ids,omitempty"`
	PrimaryURL       string   `json:"primary_url,omitempty"`
	Target           string   `json:"target,omitempty"`
	Title            string   `json:"title,omitempty"`
}

// AssetCandidate is a normalized asset extracted from scanner output, ready to be
// gated by db.EvaluateAssetGateWithRoE before insertion.
type AssetCandidate struct {
	Type         string   `json:"type"` // subdomain|ip|service|endpoint
	Domain       string   `json:"domain,omitempty"`
	IP           string   `json:"ip,omitempty"`
	URL          string   `json:"url,omitempty"`
	Port         int      `json:"port,omitempty"`
	Proto        string   `json:"proto,omitempty"`
	ServiceName  string   `json:"service_name,omitempty"`
	PageTitle    string   `json:"page_title,omitempty"`
	StatusCode   *int     `json:"status_code,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
	RecordType   string   `json:"record_type,omitempty"`
	RecordValue  []string `json:"record_value,omitempty"`
}

// FactCandidate is a concise, redacted observation suitable for record_fact.
type FactCandidate struct {
	Summary  string `json:"summary"`
	Detail   string `json:"detail,omitempty"`
	Evidence string `json:"evidence,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// Result summarizes parsed scanner output without returning bulky raw JSON dumps.
type Result struct {
	Format      string               `json:"format"`
	Path        string               `json:"path"`
	TotalItems  int                  `json:"total_items"`
	Assets      []AssetCandidate     `json:"assets"`
	Components  []ComponentCandidate `json:"components,omitempty"`
	CVEs        []CVECandidate       `json:"cves,omitempty"`
	Facts       []FactCandidate      `json:"facts"`
	Stats       map[string]int       `json:"stats"`
	Truncated   bool                 `json:"truncated,omitempty"`
	Warnings    []string             `json:"warnings,omitempty"`
}

// Options tunes parser bounds.
type Options struct {
	MaxFileBytes int64
	MaxFacts     int
	MaxAssets    int
}

func (o Options) normalized() Options {
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxFacts <= 0 {
		o.MaxFacts = 50
	}
	if o.MaxAssets <= 0 {
		o.MaxAssets = 500
	}
	return o
}

// ResolveSafePath resolves relPath strictly inside baseDir, rejecting absolute
// paths, ".." traversal, and symlink components pointing outside or inside the path.
func ResolveSafePath(baseDir, relPath string) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return "", errors.New("base directory is required")
	}
	cleanRel := strings.TrimSpace(relPath)
	if cleanRel == "" {
		return "", errors.New("path cannot be empty")
	}
	if filepath.IsAbs(cleanRel) {
		return "", fmt.Errorf("path %q must be relative to the working directory", relPath)
	}
	if strings.ContainsRune(cleanRel, '\x00') {
		return "", errors.New("path contains NUL byte")
	}
	slashRel := filepath.ToSlash(cleanRel)
	for _, seg := range strings.Split(slashRel, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal rejected: %q", relPath)
		}
	}

	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", fmt.Errorf("resolve base directory: %w", err)
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", fmt.Errorf("base directory unavailable: %w", err)
	}

	// Walk every path segment with Lstat to reject symlinks before opening.
	normRel := filepath.Clean(cleanRel)
	if normRel == "." || strings.HasPrefix(normRel, "..") {
		return "", fmt.Errorf("invalid relative path: %q", relPath)
	}
	cur := realBase
	parts := strings.Split(normRel, string(os.PathSeparator))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", fmt.Errorf("path traversal rejected: %q", relPath)
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", fmt.Errorf("stat %q: %w", relPath, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("symlink component rejected in %q", relPath)
		}
	}
	fi, err := os.Lstat(cur)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("path %q is not a regular file", relPath)
	}
	relCheck, err := filepath.Rel(realBase, cur)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		return "", fmt.Errorf("path %q escapes working directory", relPath)
	}
	return cur, nil
}

// ParseFile safely opens relPath inside baseDir and parses it according to format.
func ParseFile(baseDir, format, relPath string, opts Options) (*Result, error) {
	opts = opts.normalized()
	normFmt := strings.ToLower(strings.TrimSpace(format))
	full, err := ResolveSafePath(baseDir, relPath)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(full)
	if err != nil {
		return nil, err
	}
	if fi.Size() > opts.MaxFileBytes {
		return nil, fmt.Errorf("file %q exceeds max size (%d > %d bytes)", relPath, fi.Size(), opts.MaxFileBytes)
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, opts.MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > opts.MaxFileBytes {
		return nil, fmt.Errorf("file %q grew beyond max size (%d bytes)", relPath, opts.MaxFileBytes)
	}
	res, err := ParseBytes(normFmt, relPath, data, opts)
	if err != nil {
		return nil, err
	}
	redactResult(res)
	return res, nil
}

// ParseBytes parses scanner output bytes directly (useful for unit tests).
func ParseBytes(format, displayPath string, data []byte, opts Options) (*Result, error) {
	opts = opts.normalized()
	normFmt := strings.ToLower(strings.TrimSpace(format))
	res := &Result{
		Format: normFmt,
		Path:   displayPath,
		Assets: []AssetCandidate{},
		Facts:  []FactCandidate{},
		Stats:  map[string]int{},
	}
	var err error
	switch normFmt {
	case "nuclei-jsonl":
		err = parseNucleiJSONL(data, res, opts)
	case "ffuf-json":
		err = parseFFUFJSON(data, res, opts)
	case "httpx-jsonl":
		err = parseHTTPXJSONL(data, res, opts)
	case "nmap-xml":
		err = parseNmapXML(data, res, opts)
	case "subfinder-jsonl":
		err = parseSubfinderJSONL(data, res, opts)
	case "dnsx-jsonl":
		err = parseDNSXJSONL(data, res, opts)
	case "trivy-json":
		err = parseTrivyJSON(data, res, opts)
	case "syft-cyclonedx":
		err = parseSyftCycloneDX(data, res, opts)
	case "spdx-json":
		err = parseSPDXJSON(data, res, opts)
	case "osv-scanner-json":
		err = parseOSVScannerJSON(data, res, opts)
	case "grype-json":
		err = parseGrypeJSON(data, res, opts)
	case "npm-audit-json":
		err = parseNPMAuditJSON(data, res, opts)
	case "pip-audit-json":
		err = parsePipAuditJSON(data, res, opts)
	case "composer-audit-json":
		err = parseComposerAuditJSON(data, res, opts)
	case "govulncheck-json":
		err = parseGoVulnCheckJSON(data, res, opts)
	case "checkov-json":
		err = parseCheckovJSON(data, res, opts)
	case "gitleaks-json":
		err = parseGitleaksJSON(data, res, opts)
	case "semgrep-json":
		err = parseSemgrepJSON(data, res, opts)
	case "sarif":
		err = parseSARIF(data, res, opts)
	default:
		return nil, fmt.Errorf("unsupported format %q (supported: %s)", format, strings.Join(SupportedFormats, ", "))
	}
	if err != nil {
		return nil, err
	}
	redactResult(res)
	return res, nil
}

func redactResult(r *Result) {
	for i := range r.Facts {
		r.Facts[i].Summary = guard.RedactSecrets(r.Facts[i].Summary)
		r.Facts[i].Detail = guard.RedactSecrets(r.Facts[i].Detail)
		r.Facts[i].Evidence = guard.RedactSecrets(r.Facts[i].Evidence)
	}
	for i := range r.Warnings {
		r.Warnings[i] = guard.RedactSecrets(r.Warnings[i])
	}
}

func pushFact(res *Result, f FactCandidate, maxFacts int) {
	if len(res.Facts) >= maxFacts {
		res.Truncated = true
		return
	}
	res.Facts = append(res.Facts, f)
}

func pushAsset(res *Result, seen map[string]bool, a AssetCandidate, maxAssets int) {
	key := a.Type + "|" + strings.ToLower(a.Domain) + "|" + a.IP + "|" + a.URL + "|" + fmt.Sprint(a.Port) + "|" + a.RecordType
	if seen[key] {
		return
	}
	seen[key] = true
	if len(res.Assets) >= maxAssets {
		res.Truncated = true
		return
	}
	res.Assets = append(res.Assets, a)
}

func scanJSONL(data []byte, res *Result, fn func(line []byte) error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	malformed := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := fn(line); err != nil {
			malformed++
		}
	}
	if malformed > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("skipped %d malformed JSONL line(s)", malformed))
	}
	if err := sc.Err(); err != nil {
		res.Warnings = append(res.Warnings, "scanner error: "+err.Error())
	}
}

func clip(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen]) + "…"
}

func parseNucleiJSONL(data []byte, res *Result, opts Options) error {
	seenAssets := map[string]bool{}
	scanJSONL(data, res, func(line []byte) error {
		var rec struct {
			TemplateID string `json:"template-id"`
			MatchedAt  string `json:"matched-at"`
			Host       string `json:"host"`
			Matcher    string `json:"matcher-name"`
			Type       string `json:"type"`
			IP         string `json:"ip"`
			Info       struct {
				Name     string   `json:"name"`
				Severity string   `json:"severity"`
				Tags     []string `json:"tags"`
			} `json:"info"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return err
		}
		if rec.TemplateID == "" && rec.MatchedAt == "" {
			return errors.New("empty record")
		}
		res.TotalItems++
		sev := strings.ToLower(strings.TrimSpace(rec.Info.Severity))
		if sev == "" {
			sev = "info"
		}
		res.Stats["severity_"+sev]++
		target := rec.MatchedAt
		if target == "" {
			target = rec.Host
		}
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
			pushAsset(res, seenAssets, AssetCandidate{Type: "service", URL: target, IP: rec.IP}, opts.MaxAssets)
		}
		name := rec.Info.Name
		if name == "" {
			name = rec.TemplateID
		}
		summary := fmt.Sprintf("[nuclei/%s] %s on %s", sev, name, clip(target, 160))
		detail := fmt.Sprintf("template=%s type=%s matcher=%s tags=%s", rec.TemplateID, rec.Type, rec.Matcher, strings.Join(rec.Info.Tags, ","))
		pushFact(res, FactCandidate{
			Summary:  summary,
			Detail:   clip(detail, 400),
			Evidence: clip(fmt.Sprintf("%s -> %s (%s)", rec.TemplateID, target, sev), 300),
			Severity: sev,
		}, opts.MaxFacts)
		return nil
	})
	return nil
}

func parseFFUFJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Results []struct {
			URL      string `json:"url"`
			Status   int    `json:"status"`
			Length   int64  `json:"length"`
			Words    int    `json:"words"`
			Lines    int    `json:"lines"`
			Redirect string `json:"redirectlocation"`
			Host     string `json:"host"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse ffuf-json: %w", err)
	}
	seenAssets := map[string]bool{}
	for _, item := range doc.Results {
		res.TotalItems++
		res.Stats[fmt.Sprintf("status_%d", item.Status)]++
		st := item.Status
		if strings.HasPrefix(item.URL, "http://") || strings.HasPrefix(item.URL, "https://") {
			pushAsset(res, seenAssets, AssetCandidate{Type: "endpoint", URL: item.URL, StatusCode: &st}, opts.MaxAssets)
		}
		detail := fmt.Sprintf("status=%d len=%d words=%d lines=%d", item.Status, item.Length, item.Words, item.Lines)
		if item.Redirect != "" {
			detail += " redirect=" + clip(item.Redirect, 140)
		}
		pushFact(res, FactCandidate{
			Summary:  fmt.Sprintf("[ffuf %d] %s", item.Status, clip(item.URL, 160)),
			Detail:   detail,
			Evidence: clip(item.URL+" ("+detail+")", 300),
		}, opts.MaxFacts)
	}
	return nil
}

func parseHTTPXJSONL(data []byte, res *Result, opts Options) error {
	seenAssets := map[string]bool{}
	scanJSONL(data, res, func(line []byte) error {
		var rec struct {
			URL        string   `json:"url"`
			StatusCode int      `json:"status_code"`
			Title      string   `json:"title"`
			Tech       []string `json:"tech"`
			Host       string   `json:"host"`
			CDNName    string   `json:"cdn_name"`
			Webserver  string   `json:"webserver"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return err
		}
		if rec.URL == "" {
			return errors.New("missing url")
		}
		res.TotalItems++
		res.Stats[fmt.Sprintf("status_%d", rec.StatusCode)]++
		st := rec.StatusCode
		tech := append([]string(nil), rec.Tech...)
		if rec.Webserver != "" {
			tech = append(tech, rec.Webserver)
		}
		if rec.CDNName != "" {
			tech = append(tech, "cdn:"+rec.CDNName)
		}
		pushAsset(res, seenAssets, AssetCandidate{
			Type:         "service",
			URL:          rec.URL,
			IP:           rec.Host,
			StatusCode:   &st,
			PageTitle:    clip(rec.Title, 120),
			Technologies: tech,
		}, opts.MaxAssets)
		pushFact(res, FactCandidate{
			Summary:  fmt.Sprintf("[httpx %d] %s (%s)", rec.StatusCode, clip(rec.URL, 140), clip(rec.Title, 60)),
			Detail:   "tech=" + strings.Join(tech, ","),
			Evidence: clip(rec.URL+" ["+fmt.Sprint(rec.StatusCode)+"]", 240),
		}, opts.MaxFacts)
		return nil
	})
	return nil
}

func parseNmapXML(data []byte, res *Result, opts Options) error {
	var doc struct {
		Hosts []struct {
			Status struct {
				State string `xml:"state,attr"`
			} `xml:"status"`
			Addresses []struct {
				Addr     string `xml:"addr,attr"`
				AddrType string `xml:"addrtype,attr"`
			} `xml:"address"`
			Hostnames []struct {
				Name string `xml:"name,attr"`
			} `xml:"hostnames>hostname"`
			Ports []struct {
				Protocol string `xml:"protocol,attr"`
				PortID   int    `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name    string   `xml:"name,attr"`
					Product string   `xml:"product,attr"`
					Version string   `xml:"version,attr"`
					CPEs    []string `xml:"cpe"`
				} `xml:"service"`
			} `xml:"ports>port"`
			OS struct {
				Matches []struct {
					Name     string `xml:"name,attr"`
					Accuracy string `xml:"accuracy,attr"`
				} `xml:"osmatch"`
			} `xml:"os"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse nmap-xml: %w", err)
	}
	seenAssets := map[string]bool{}
	for _, h := range doc.Hosts {
		if h.Status.State != "" && h.Status.State != "up" {
			continue
		}
		ip := ""
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				ip = a.Addr
				break
			}
		}
		host := ""
		if len(h.Hostnames) > 0 {
			host = h.Hostnames[0].Name
		}
		if ip != "" {
			pushAsset(res, seenAssets, AssetCandidate{Type: "ip", IP: ip, Domain: host}, opts.MaxAssets)
		}
		if len(h.OS.Matches) > 0 && strings.TrimSpace(h.OS.Matches[0].Name) != "" {
			om := h.OS.Matches[0]
			res.Stats["os_identified"]++
			pushFact(res, FactCandidate{
				Summary:  fmt.Sprintf("[nmap-os] %s -> %s (accuracy=%s%%)", ip, clip(om.Name, 100), om.Accuracy),
				Evidence: clip(om.Name+" ("+om.Accuracy+"%)", 200),
			}, opts.MaxFacts)
			res.Components = append(res.Components, ComponentCandidate{
				Ecosystem: "os",
				Name:      om.Name,
				PkgType:   "os",
			})
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			res.TotalItems++
			res.Stats["open_ports"]++
			svcName := strings.TrimSpace(p.Service.Name)
			ver := strings.TrimSpace(strings.TrimSpace(p.Service.Product + " " + p.Service.Version))
			if len(p.Service.CPEs) > 0 || p.Service.Product != "" {
				cpe := ""
				if len(p.Service.CPEs) > 0 {
					cpe = p.Service.CPEs[0]
				}
				res.Components = append(res.Components, ComponentCandidate{
					Ecosystem: "service",
					Name:      strings.TrimSpace(p.Service.Product),
					Version:   strings.TrimSpace(p.Service.Version),
					CPE:       cpe,
					PkgType:   "server",
				})
			}
			pushAsset(res, seenAssets, AssetCandidate{
				Type:        "service",
				IP:          ip,
				Domain:      host,
				Port:        p.PortID,
				Proto:       p.Protocol,
				ServiceName: svcName,
			}, opts.MaxAssets)
			target := ip
			if target == "" {
				target = host
			}
			pushFact(res, FactCandidate{
				Summary:  fmt.Sprintf("[nmap] %s:%d/%s open (%s)", target, p.PortID, p.Protocol, svcName),
				Detail:   ver,
				Evidence: clip(fmt.Sprintf("%s %d/%s %s %s", target, p.PortID, p.Protocol, svcName, ver), 260),
			}, opts.MaxFacts)
		}
	}
	return nil
}

func parseSubfinderJSONL(data []byte, res *Result, opts Options) error {
	seenAssets := map[string]bool{}
	scanJSONL(data, res, func(line []byte) error {
		var rec struct {
			Host   string `json:"host"`
			Source string `json:"source"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return err
		}
		h := strings.ToLower(strings.TrimSpace(rec.Host))
		if h == "" {
			return errors.New("missing host")
		}
		res.TotalItems++
		res.Stats["subdomains"]++
		pushAsset(res, seenAssets, AssetCandidate{Type: "subdomain", Domain: h}, opts.MaxAssets)
		pushFact(res, FactCandidate{
			Summary:  fmt.Sprintf("[subfinder] %s", h),
			Detail:   "source=" + rec.Source,
			Evidence: h,
		}, opts.MaxFacts)
		return nil
	})
	return nil
}

func parseDNSXJSONL(data []byte, res *Result, opts Options) error {
	seenAssets := map[string]bool{}
	scanJSONL(data, res, func(line []byte) error {
		var rec struct {
			Host  string   `json:"host"`
			A     []string `json:"a"`
			AAAA  []string `json:"aaaa"`
			CNAME []string `json:"cname"`
			MX    []string `json:"mx"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return err
		}
		h := strings.ToLower(strings.TrimSpace(rec.Host))
		if h == "" {
			return errors.New("missing host")
		}
		res.TotalItems++
		if len(rec.A) > 0 {
			res.Stats["a_records"] += len(rec.A)
			pushAsset(res, seenAssets, AssetCandidate{Type: "subdomain", Domain: h, RecordType: "A", RecordValue: rec.A}, opts.MaxAssets)
		} else {
			pushAsset(res, seenAssets, AssetCandidate{Type: "subdomain", Domain: h}, opts.MaxAssets)
		}
		for _, ip := range append(append([]string(nil), rec.A...), rec.AAAA...) {
			pushAsset(res, seenAssets, AssetCandidate{Type: "ip", IP: ip, Domain: h}, opts.MaxAssets)
		}
		summary := fmt.Sprintf("[dnsx] %s A=%v CNAME=%v", h, rec.A, rec.CNAME)
		pushFact(res, FactCandidate{
			Summary:  clip(summary, 200),
			Detail:   clip(fmt.Sprintf("AAAA=%v MX=%v", rec.AAAA, rec.MX), 300),
			Evidence: clip(summary, 240),
		}, opts.MaxFacts)
		return nil
	})
	return nil
}

func parseTrivyJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Results []struct {
			Target          string `json:"Target"`
			Class           string `json:"Class"`
			Type            string `json:"Type"`
			Vulnerabilities []struct {
				VulnerabilityID  string   `json:"VulnerabilityID"`
				PkgName          string   `json:"PkgName"`
				InstalledVersion string   `json:"InstalledVersion"`
				FixedVersion     string   `json:"FixedVersion"`
				Severity         string   `json:"Severity"`
				Title            string   `json:"Title"`
				PrimaryURL       string   `json:"PrimaryURL"`
				CweIDs           []string `json:"CweIDs"`
				PkgIdentifier    struct {
					PURL string `json:"PURL"`
				} `json:"PkgIdentifier"`
				CVSS map[string]struct {
					V3Vector string  `json:"V3Vector"`
					V3Score  float64 `json:"V3Score"`
				} `json:"CVSS"`
			} `json:"Vulnerabilities"`
			Misconfigurations []struct {
				ID       string `json:"ID"`
				Title    string `json:"Title"`
				Severity string `json:"Severity"`
			} `json:"Misconfigurations"`
			Secrets []struct {
				RuleID    string `json:"RuleID"`
				Severity  string `json:"Severity"`
				Title     string `json:"Title"`
				StartLine int    `json:"StartLine"`
			} `json:"Secrets"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse trivy-json: %w", err)
	}
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			res.TotalItems++
			sev := strings.ToLower(v.Severity)
			res.Stats["vuln_"+sev]++
			var cvssScore float64
			var cvssVec string
			for _, c := range v.CVSS {
				if c.V3Score > cvssScore {
					cvssScore = c.V3Score
					cvssVec = c.V3Vector
				}
			}
			res.CVEs = append(res.CVEs, CVECandidate{
				ID:               strings.ToUpper(v.VulnerabilityID),
				PkgName:          v.PkgName,
				Ecosystem:        r.Type,
				InstalledVersion: v.InstalledVersion,
				FixedVersion:     v.FixedVersion,
				Severity:         sev,
				CVSSScore:        cvssScore,
				CVSSVector:       cvssVec,
				CWEIDs:           v.CweIDs,
				PrimaryURL:       v.PrimaryURL,
				Target:           r.Target,
				Title:            v.Title,
			})
			if v.PkgName != "" {
				res.Components = append(res.Components, ComponentCandidate{
					Ecosystem: r.Type,
					Name:      v.PkgName,
					Version:   v.InstalledVersion,
					PURL:      v.PkgIdentifier.PURL,
					PkgType:   r.Class,
				})
			}
			pushFact(res, FactCandidate{
				Summary:  fmt.Sprintf("[trivy/%s] %s in %s@%s (%s)", sev, v.VulnerabilityID, v.PkgName, v.InstalledVersion, clip(r.Target, 80)),
				Detail:   clip(fmt.Sprintf("fix=%s eco=%s cvss=%.1f title=%s", v.FixedVersion, r.Type, cvssScore, v.Title), 300),
				Evidence: clip(fmt.Sprintf("%s %s@%s -> fix %s", v.VulnerabilityID, v.PkgName, v.InstalledVersion, v.FixedVersion), 240),
				Severity: sev,
			}, opts.MaxFacts)
		}
		for _, m := range r.Misconfigurations {
			res.TotalItems++
			sev := strings.ToLower(m.Severity)
			res.Stats["misconfig_"+sev]++
			pushFact(res, FactCandidate{
				Summary:  fmt.Sprintf("[trivy-misconfig/%s] %s: %s (%s)", sev, m.ID, clip(m.Title, 100), clip(r.Target, 60)),
				Evidence: clip(m.ID+" in "+r.Target, 240),
				Severity: sev,
			}, opts.MaxFacts)
		}
		for _, s := range r.Secrets {
			res.TotalItems++
			sev := strings.ToLower(s.Severity)
			res.Stats["secret_"+sev]++
			// Never include raw match values from secret scanners.
			pushFact(res, FactCandidate{
				Summary:  fmt.Sprintf("[trivy-secret/%s] %s at %s:%d (redacted)", sev, s.RuleID, clip(r.Target, 90), s.StartLine),
				Detail:   clip(s.Title, 200),
				Evidence: fmt.Sprintf("rule=%s file=%s line=%d (raw value redacted)", s.RuleID, r.Target, s.StartLine),
				Severity: sev,
			}, opts.MaxFacts)
		}
	}
	return nil
}

func parseSyftCycloneDX(data []byte, res *Result, opts Options) error {
	var doc struct {
		Components []struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			Type     string `json:"type"`
			Purl     string `json:"purl"`
			CPE      string `json:"cpe"`
			Licenses []struct {
				License struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"license"`
			} `json:"licenses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse syft-cyclonedx: %w", err)
	}
	eco := map[string]int{}
	for _, c := range doc.Components {
		res.TotalItems++
		kind := c.Type
		if strings.HasPrefix(c.Purl, "pkg:") {
			rest := strings.TrimPrefix(c.Purl, "pkg:")
			if idx := strings.IndexByte(rest, '/'); idx > 0 {
				kind = rest[:idx]
			}
		}
		if kind == "" {
			kind = "unknown"
		}
		lic := ""
		if len(c.Licenses) > 0 {
			lic = c.Licenses[0].License.ID
			if lic == "" {
				lic = c.Licenses[0].License.Name
			}
		}
		res.Components = append(res.Components, ComponentCandidate{
			Ecosystem: kind,
			Name:      c.Name,
			Version:   c.Version,
			PURL:      c.Purl,
			CPE:       c.CPE,
			PkgType:   c.Type,
			License:   lic,
		})
		eco[kind]++
		res.Stats["eco_"+kind]++
	}
	keys := make([]string, 0, len(eco))
	for k := range eco {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, eco[k]))
	}
	pushFact(res, FactCandidate{
		Summary:  fmt.Sprintf("[sbom] %d components inventoried", res.TotalItems),
		Detail:   strings.Join(parts, ", "),
		Evidence: clip("ecosystems: "+strings.Join(parts, ", "), 280),
	}, opts.MaxFacts)
	return nil
}

func parseGitleaksJSON(data []byte, res *Result, opts Options) error {
	var items []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		Commit      string `json:"Commit"`
	}
	if err := json.Unmarshal(data, &items); err != nil {
		return fmt.Errorf("parse gitleaks-json: %w", err)
	}
	for _, it := range items {
		res.TotalItems++
		res.Stats["rule_"+it.RuleID]++
		// Intentionally omit Secret/Match fields so raw credentials never enter LLM context.
		loc := fmt.Sprintf("%s:%d", clip(it.File, 120), it.StartLine)
		if it.Commit != "" {
			loc += " (commit " + clip(it.Commit, 12) + ")"
		}
		pushFact(res, FactCandidate{
			Summary:  fmt.Sprintf("[gitleaks] %s at %s (redacted)", it.RuleID, loc),
			Detail:   clip(it.Description, 200),
			Evidence: "rule=" + it.RuleID + " location=" + loc + " (raw secret intentionally omitted)",
			Severity: "high",
		}, opts.MaxFacts)
	}
	return nil
}

func parseSemgrepJSON(data []byte, res *Result, opts Options) error {
	var doc struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse semgrep-json: %w", err)
	}
	for _, r := range doc.Results {
		res.TotalItems++
		sev := strings.ToLower(r.Extra.Severity)
		if sev == "" {
			sev = "info"
		}
		res.Stats["severity_"+sev]++
		loc := fmt.Sprintf("%s:%d", clip(r.Path, 120), r.Start.Line)
		pushFact(res, FactCandidate{
			Summary:  fmt.Sprintf("[semgrep/%s] %s at %s", sev, clip(r.CheckID, 90), loc),
			Detail:   clip(r.Extra.Message, 280),
			Evidence: loc + " " + r.CheckID,
			Severity: sev,
		}, opts.MaxFacts)
	}
	return nil
}

func parseSARIF(data []byte, res *Result, opts Options) error {
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name string `json:"name"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse sarif: %w", err)
	}
	seenAssets := map[string]bool{}
	for _, run := range doc.Runs {
		tool := run.Tool.Driver.Name
		if tool == "" {
			tool = "sarif"
		}
		for _, r := range run.Results {
			res.TotalItems++
			lvl := strings.ToLower(r.Level)
			if lvl == "" {
				lvl = "warning"
			}
			res.Stats["level_"+lvl]++
			loc := ""
			if len(r.Locations) > 0 {
				uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
				line := r.Locations[0].PhysicalLocation.Region.StartLine
				if line > 0 {
					loc = fmt.Sprintf("%s:%d", uri, line)
				} else {
					loc = uri
				}
				if u, err := url.Parse(uri); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
					pushAsset(res, seenAssets, AssetCandidate{Type: "endpoint", URL: uri}, opts.MaxAssets)
				}
			}
			summary := fmt.Sprintf("[%s/%s] %s", tool, lvl, clip(r.RuleID, 80))
			if loc != "" {
				summary += " at " + clip(loc, 90)
			}
			pushFact(res, FactCandidate{
				Summary:  summary,
				Detail:   clip(r.Message.Text, 280),
				Evidence: clip(summary+" — "+r.Message.Text, 280),
				Severity: lvl,
			}, opts.MaxFacts)
		}
	}
	return nil
}
