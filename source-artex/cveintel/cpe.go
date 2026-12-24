package cveintel

import (
	"encoding/json"
	"net/url"
	"os"
	"strings"
)

// CPE23 represents a parsed CPE 2.3 formatted string.
type CPE23 struct {
	Raw     string `json:"raw"`
	Part    string `json:"part"` // a | o | h
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Version string `json:"version"`
	Update  string `json:"update"`
}

// ParseCPE23 parses a standard cpe:2.3:part:vendor:product:version:... URI.
func ParseCPE23(raw string) (CPE23, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "cpe:2.3:") {
		return CPE23{}, false
	}
	parts := strings.Split(s, ":")
	if len(parts) < 6 {
		return CPE23{}, false
	}
	return CPE23{
		Raw:     s,
		Part:    strings.ToLower(parts[2]),
		Vendor:  strings.ToLower(parts[3]),
		Product: strings.ToLower(parts[4]),
		Version: strings.ToLower(parts[5]),
		Update:  func() string {
			if len(parts) > 6 {
				return strings.ToLower(parts[6])
			}
			return "*"
		}(),
	}, true
}

// MatchesCPE reports whether an observed asset CPE matches a target advisory CPE pattern.
// Requires concrete product match and vendor match whenever the advisory specifies a vendor
// so empty/"*" wildcards on assets cannot falsely match unrelated advisories.
func MatchesCPE(observed, pattern string) bool {
	obs, ok1 := ParseCPE23(observed)
	pat, ok2 := ParseCPE23(pattern)
	if !ok1 || !ok2 {
		return false
	}
	isWild := func(s string) bool { return s == "" || s == "*" || s == "-" }
	// Product must be concrete on both sides and match exactly.
	if isWild(obs.Product) || isWild(pat.Product) || obs.Product != pat.Product {
		return false
	}
	// If advisory specifies a vendor, asset vendor must also be concrete and match.
	if !isWild(pat.Vendor) && (isWild(obs.Vendor) || obs.Vendor != pat.Vendor) {
		return false
	}
	eqPart := func(a, b string) bool { return isWild(a) || isWild(b) || a == b }
	eqVer := func(a, b string) bool { return isWild(b) || a == b }
	return eqPart(obs.Part, pat.Part) && eqVer(obs.Version, pat.Version)
}

// ParsePURL extracts ecosystem, package name, and version from a Package URL (pkg:type/[namespace/]name@version).
func ParsePURL(raw string) (ecosystem, name, version string, ok bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "pkg:") {
		return "", "", "", false
	}
	body := strings.TrimPrefix(s, "pkg:")
	if idx := strings.IndexAny(body, "?#"); idx >= 0 {
		body = body[:idx]
	}
	slash := strings.IndexByte(body, '/')
	if slash <= 0 {
		return "", "", "", false
	}
	eco := strings.ToLower(body[:slash])
	rest := body[slash+1:]
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		version, _ = url.PathUnescape(rest[at+1:])
		rest = rest[:at]
	}
	name, _ = url.PathUnescape(rest)
	return NormalizeEcosystem(eco), name, version, name != ""
}

// NormalizeEcosystem maps scanner/PURL ecosystem tokens to canonical OSV/ARTEX ecosystem names.
func NormalizeEcosystem(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pypi", "pip", "python", "pipenv", "poetry":
		return "PyPI"
	case "npm", "node", "nodejs", "yarn", "pnpm":
		return "npm"
	case "maven", "java", "pom", "gradle", "jar":
		return "Maven"
	case "composer", "php", "packagist":
		return "Packagist"
	case "go", "golang", "gomod":
		return "Go"
	case "deb", "debian":
		return "Debian"
	case "ubuntu":
		return "Ubuntu"
	case "rpm", "redhat", "rhel", "centos", "rocky", "alma":
		return "Red Hat"
	case "apk", "alpine":
		return "Alpine"
	case "nuget", "dotnet", "csharp":
		return "NuGet"
	case "cargo", "crates", "rust":
		return "crates.io"
	case "gem", "rubygems", "ruby":
		return "RubyGems"
	case "android":
		return "Android"
	case "windows", "msrc":
		return "Windows"
	case "firmware":
		return "Firmware"
	default:
		return strings.TrimSpace(raw)
	}
}

// TechCPEMapping represents one signature entry in wordlists/tech-cpe-map.json.
type TechCPEMapping struct {
	Signature string `json:"signature"`
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Part      string `json:"part"` // a | o | h
	Ecosystem string `json:"ecosystem,omitempty"`
	Category  string `json:"category,omitempty"` // web_server|database|cms|framework|network|os|runtime
}

// LoadTechCPEMap reads tech-cpe-map.json from disk.
func LoadTechCPEMap(path string) ([]TechCPEMapping, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Mappings []TechCPEMapping `json:"mappings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return doc.Mappings, nil
}

// InferCPEFromTech attempts to map a fingerprint string (e.g. "nginx/1.24.0") to a CPE 2.3 URI.
func InferCPEFromTech(tech string, maps []TechCPEMapping) (cpe string, ecosystem string, ok bool) {
	low := strings.ToLower(strings.TrimSpace(tech))
	if low == "" {
		return "", "", false
	}
	for _, m := range maps {
		sig := strings.ToLower(strings.TrimSpace(m.Signature))
		if sig == "" || !strings.Contains(low, sig) {
			continue
		}
		ver := "*"
		// Extract trailing version token like "nginx/1.24.0" or "Apache 2.4.57"
		for _, sep := range []string{"/", " ", ":"} {
			if idx := strings.Index(low, sig+sep); idx >= 0 {
				rest := strings.TrimSpace(low[idx+len(sig)+1:])
				fields := strings.FieldsFunc(rest, func(r rune) bool {
					return r == ' ' || r == ',' || r == ';' || r == '(' || r == ')'
				})
				if len(fields) > 0 && len(fields[0]) > 0 && fields[0][0] >= '0' && fields[0][0] <= '9' {
					ver = fields[0]
					break
				}
			}
		}
		part := m.Part
		if part == "" {
			part = "a"
		}
		return "cpe:2.3:" + part + ":" + m.Vendor + ":" + m.Product + ":" + ver + ":*:*:*:*:*:*:*", m.Ecosystem, true
	}
	return "", "", false
}
