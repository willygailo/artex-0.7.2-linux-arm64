package guard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

var (
	reCmdURL        = regexp.MustCompile(`https?://[^\s"'` + "`" + `|;&<>]+`)
	reCmdDomain     = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b`)
	reCmdIPv4OrCIDR = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	reCmdHostHeader = regexp.MustCompile(`(?i)\bHost\s*:\s*([a-zA-Z0-9.-]+(?::\d+)?)`)
	reCmdTargetFlag = regexp.MustCompile(`(?i)(?:^|\s)(?:-u|--url|-d|--domain|--target|-h)\s+["']?([a-zA-Z0-9._:-]+(?:/\d{1,3})?)`)
)

// nonDomainExts avoids flagging local file names like scan.json or report.xml as DNS hosts.
var nonDomainExts = map[string]bool{
	"json": true, "jsonl": true, "xml": true, "txt": true, "csv": true, "md": true,
	"yaml": true, "yml": true, "toml": true, "log": true, "gz": true, "tar": true,
	"zip": true, "png": true, "jpg": true, "jpeg": true, "svg": true, "pdf": true,
	"html": true, "htm": true, "css": true, "js": true, "ts": true, "tsx": true,
	"py": true, "go": true, "sh": true, "sql": true, "bak": true, "conf": true,
	"cfg": true, "ini": true, "env": true, "key": true, "pem": true, "crt": true,
	"sarif": true, "bin": true, "out": true, "tmp": true,
}

func addUnique(seen map[string]bool, dst *[]string, v string) {
	v = strings.ToLower(strings.Trim(strings.TrimSpace(v), ".,;:)'\""))
	if v == "" || seen[v] {
		return
	}
	seen[v] = true
	*dst = append(*dst, v)
}

func looksLikeDomain(h string) bool {
	if strings.Contains(h, ":") {
		host, _, err := net.SplitHostPort(h)
		if err == nil {
			h = host
		}
	}
	if net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return false
	}
	parts := strings.Split(h, ".")
	tld := strings.ToLower(parts[len(parts)-1])
	if nonDomainExts[tld] {
		return false
	}
	return len(tld) >= 2 && len(tld) <= 24
}

// ExtractCommandTargets pulls candidate URLs, domains, and IPs/CIDRs referenced
// in a Bash command so every active block rule (not just .gov/.edu) is enforced.
func ExtractCommandTargets(cmd string) (domains, urls []string) {
	d, _, u := ExtractAllCommandTargets(cmd)
	return d, u
}

// ExtractAllCommandTargets extracts domains, bare IPv4/CIDR values, and URLs from cmd.
func ExtractAllCommandTargets(cmd string) (domains, ips, urls []string) {
	seenD := map[string]bool{}
	seenI := map[string]bool{}
	seenU := map[string]bool{}

	for _, raw := range reCmdURL.FindAllString(cmd, -1) {
		raw = strings.TrimRight(raw, ".,;:)'\"")
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			addUnique(seenU, &urls, raw)
			h := strings.ToLower(u.Hostname())
			if net.ParseIP(h) != nil {
				addUnique(seenI, &ips, h)
			} else {
				addUnique(seenD, &domains, h)
			}
		}
	}
	for _, m := range reCmdHostHeader.FindAllStringSubmatch(cmd, -1) {
		if len(m) < 2 {
			continue
		}
		h := m[1]
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		if net.ParseIP(h) != nil {
			addUnique(seenI, &ips, h)
		} else if looksLikeDomain(h) {
			addUnique(seenD, &domains, h)
		}
	}
	for _, m := range reCmdTargetFlag.FindAllStringSubmatch(cmd, -1) {
		if len(m) < 2 {
			continue
		}
		tok := m[1]
		if _, _, err := net.ParseCIDR(tok); err == nil || net.ParseIP(tok) != nil {
			addUnique(seenI, &ips, tok)
		} else if looksLikeDomain(tok) {
			addUnique(seenD, &domains, tok)
		}
	}
	for _, ip := range reCmdIPv4OrCIDR.FindAllString(cmd, -1) {
		if _, _, err := net.ParseCIDR(ip); err == nil {
			addUnique(seenI, &ips, ip)
		} else if parsed := net.ParseIP(ip); parsed != nil {
			addUnique(seenI, &ips, parsed.String())
		}
	}
	for _, h := range reCmdDomain.FindAllString(cmd, -1) {
		if looksLikeDomain(h) {
			addUnique(seenD, &domains, h)
		}
	}
	return domains, ips, urls
}

// CheckCommandTargets evaluates URLs, domains, IPs, and CIDRs in a Bash command
// against all active asset block/allow rules and optional RoE authorization.
// Returns (blocked, reason, overridden).
func CheckCommandTargets(cmd string, blockRules, allowRules []db.AssetInterceptRule, roe *db.TaskRoE, now time.Time) (blocked bool, reason string, overridden bool) {
	if strings.TrimSpace(cmd) == "" || (len(blockRules) == 0 && len(allowRules) == 0) {
		return false, "", false
	}
	domains, ips, urls := ExtractAllCommandTargets(cmd)
	if len(domains) == 0 && len(ips) == 0 && len(urls) == 0 {
		return false, "", false
	}
	// Strip CIDR masks for exact IP matching where EvaluateAssetGateWithRoE expects IPs,
	// while keeping raw tokens so CIDR rules also evaluate properly.
	evalIPs := make([]string, 0, len(ips))
	for _, tok := range ips {
		evalIPs = append(evalIPs, tok)
		if ip, _, err := net.ParseCIDR(tok); err == nil {
			evalIPs = append(evalIPs, ip.String())
		}
	}
	d := db.EvaluateAssetGateWithRoE(blockRules, allowRules, roe, now, domains, evalIPs, urls)
	if !d.Allowed {
		return true, fmt.Sprintf("Command references blocked target (%s). Verify scope or configure an active RoE + exact allow rule.", d.Reason), false
	}
	return false, "", d.Overridden
}
