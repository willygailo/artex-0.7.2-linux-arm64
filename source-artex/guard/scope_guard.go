package guard

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

var (
	reCmdURL  = regexp.MustCompile(`https?://[^\s"'` + "`" + `|;&<>]+`)
	reCmdHost = regexp.MustCompile(`\b(?:[a-zA-Z0-9-]+\.)+(?:gov|edu)(?:\.[a-zA-Z]{2,3})?\b`)
)

// ExtractCommandTargets pulls candidate URLs, domains, and IPs referenced in a Bash command.
func ExtractCommandTargets(cmd string) (domains, urls []string) {
	seenD := map[string]bool{}
	seenU := map[string]bool{}
	for _, raw := range reCmdURL.FindAllString(cmd, -1) {
		raw = strings.TrimRight(raw, ".,;:)")
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			if !seenU[raw] {
				seenU[raw] = true
				urls = append(urls, raw)
			}
			h := strings.ToLower(u.Hostname())
			if !seenD[h] {
				seenD[h] = true
				domains = append(domains, h)
			}
		}
	}
	for _, h := range reCmdHost.FindAllString(cmd, -1) {
		lh := strings.ToLower(strings.TrimSpace(h))
		if lh != "" && !seenD[lh] {
			seenD[lh] = true
			domains = append(domains, lh)
		}
	}
	return domains, urls
}

// CheckCommandTargets evaluates URLs/domains in a Bash command against asset
// block/allow rules and optional RoE authorization. Returns (blocked, reason, overridden).
func CheckCommandTargets(cmd string, blockRules, allowRules []db.AssetInterceptRule, roe *db.TaskRoE, now time.Time) (blocked bool, reason string, overridden bool) {
	if strings.TrimSpace(cmd) == "" || len(blockRules) == 0 {
		return false, "", false
	}
	domains, urls := ExtractCommandTargets(cmd)
	if len(domains) == 0 && len(urls) == 0 {
		return false, "", false
	}
	d := db.EvaluateAssetGateWithRoE(blockRules, allowRules, roe, now, domains, nil, urls)
	if !d.Allowed {
		return true, fmt.Sprintf("Command references blocked target (%s). Verify scope or configure an active RoE + exact allow rule.", d.Reason), false
	}
	return false, "", d.Overridden
}
