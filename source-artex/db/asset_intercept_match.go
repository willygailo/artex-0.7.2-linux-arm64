package db

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// canonicalDomain decodes percent-encoded dots, strips whitespace/trailing dots/brackets,
// and lowercases the host so %2e, trailing dots, and casing tricks cannot bypass rules.
func canonicalDomain(raw string) string {
	s := strings.TrimSpace(raw)
	if dec, err := url.PathUnescape(s); err == nil && dec != "" {
		s = dec
	}
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if i := strings.IndexByte(s, '%'); i > 0 {
		// Strip IPv6 zone identifier if present.
		s = s[:i]
	}
	s = strings.TrimRight(s, ".")
	return strings.ToLower(s)
}

// canonicalIP parses standard IPv4/IPv6 plus legacy octal/hex/integer IPv4 forms.
func canonicalIP(raw string) net.IP {
	s := canonicalDomain(raw)
	if s == "" {
		return nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip
	}
	// Single decimal or hex integer IPv4 (e.g., 2130706433 or 0x7f000001).
	if n, err := strconv.ParseUint(s, 0, 32); err == nil {
		return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	// Dotted legacy octal/hex octets (e.g., 0177.0.0.1 or 0x7f.0.0.1).
	parts := strings.Split(s, ".")
	if len(parts) == 4 {
		var octets [4]byte
		for i, part := range parts {
			if part == "" {
				return nil
			}
			v, err := strconv.ParseUint(part, 0, 8)
			if err != nil {
				return nil
			}
			octets[i] = byte(v)
		}
		return net.IPv4(octets[0], octets[1], octets[2], octets[3])
	}
	return nil
}

func canonicalURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.ToLower(s)
	}
	host := canonicalDomain(u.Hostname())
	if ip := canonicalIP(host); ip != nil {
		host = ip.String()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	if port := u.Port(); port != "" {
		u.Host = host + ":" + port
	} else if host != "" {
		u.Host = host
	}
	return strings.ToLower(u.String())
}

// 资产拦截规则的匹配/执行层。asset_intercept.go 只负责规则存储，这里负责把
// 「目标资产」的域名/IP/URL 与启用中的规则做匹配。供 agent 工具（add_intent、
// insert_assets）在下发意图 / 插入资产前调用，命中则拒绝。

// AssetInterceptKindLabel 返回 kind 的中文标签，用于给 agent 的说明消息。
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "Domain (exact)"
	case "exact_ip":
		return "IP (exact)"
	case "exact_url":
		return "URL (exact)"
	case "fuzzy_domain":
		return "Domain (fuzzy)"
	case "fuzzy_ip":
		return "IP (fuzzy)"
	case "fuzzy_url":
		return "URL (fuzzy)"
	case "cidr":
		return "CIDR range"
	}
	return kind
}

// Reason 返回一条可读的命中原因，形如：命中资产拦截规则 [域名(模糊): .gov.cn]（备注）。
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("Matched asset intercept rule [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += " (" + note + ")"
	}
	return s
}

// matchOne 判断单条启用规则是否命中给定的域名/IP/URL 候选串，返回命中的具体值。
func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		cp := canonicalDomain(p)
		for _, d := range domains {
			if canonicalDomain(d) == cp {
				return d, true
			}
		}
	case "exact_ip":
		pip := canonicalIP(p)
		for _, ip := range ips {
			cip := canonicalIP(ip)
			if (pip != nil && cip != nil && pip.Equal(cip)) || strings.TrimSpace(ip) == p {
				return ip, true
			}
		}
	case "exact_url":
		cp := canonicalURL(p)
		for _, u := range urls {
			if canonicalURL(u) == cp {
				return u, true
			}
		}
	case "fuzzy_domain":
		lp := canonicalDomain(p)
		for _, d := range domains {
			ld := canonicalDomain(d)
			if ld == "" {
				continue
			}
			// Built-in leading-dot TLD rules (e.g. .gov, .edu) match on a domain
			// boundary so unrelated hosts like my.gov-demo.com are not falsely blocked.
			if r.Builtin && strings.HasPrefix(lp, ".") {
				if ld == strings.TrimPrefix(lp, ".") || strings.HasSuffix(ld, lp) {
					return d, true
				}
				continue
			}
			if strings.Contains(ld, lp) {
				return d, true
			}
		}
	case "fuzzy_ip":
		for _, ip := range ips {
			cip := canonicalIP(ip)
			if cip != nil && strings.Contains(cip.String(), p) {
				return ip, true
			}
			if ip != "" && strings.Contains(ip, p) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lp := strings.ToLower(p)
		for _, u := range urls {
			cu := canonicalURL(u)
			if cu != "" && (strings.Contains(cu, lp) || strings.Contains(strings.ToLower(u), lp)) {
				return u, true
			}
		}
	case "cidr":
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			if pip := canonicalIP(ip); pip != nil && ipnet.Contains(pip) {
				return ip, true
			}
		}
	}
	return "", false
}

// MatchAssetInterceptRules 返回第一条命中给定 域名/IP/URL 候选串的启用规则，及命中的具体值。
// 供 insert_assets 用原始输入（尚未落库的 assetInputItem）匹配。
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

// interceptCandidates 提取一个已落库资产用于拦截匹配的 域名/IP/URL 候选串。
// URL 的 host 会被拆出并归类，使「只带 URL」的服务类资产也能被 域名/IP 规则命中。
func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, a.Domain)
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// InterceptLabel 返回资产的简短标识，用于给 agent 的说明消息。
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("Asset#%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule 判断规则集里是否存在任一启用规则。
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision 是「先拦截后允许」闸门对一组候选串的判定结果。
type AssetGateDecision struct {
	Allowed    bool
	Reason     string // 被拒原因（不含资产标识）；Allowed=true 时为空
	Overridden bool   // true when a built-in global block was bypassed under an active RoE + exact allow rule
}

// EvaluateAssetGate 执行任务级闸门判定（无 RoE override）：
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	return EvaluateAssetGateWithRoE(blockRules, allowRules, nil, time.Now(), domains, ips, urls)
}

// EvaluateAssetGateWithRoE evaluates asset rules with optional task-scoped RoE override:
//  1. Non-built-in (operator) block rules ALWAYS deny.
//  2. Built-in global block rules (.gov/.edu) deny UNLESS the task has an active,
//     unexpired RoE record AND an exact/bounded-CIDR enabled task allow rule matches.
//  3. If any task-level allow rule is enabled, the asset must match at least one allow rule.
//  4. Otherwise allow.
func EvaluateAssetGateWithRoE(blockRules, allowRules []AssetInterceptRule, roe *TaskRoE, now time.Time, domains, ips, urls []string) AssetGateDecision {
	var operatorBlocks, builtinBlocks []AssetInterceptRule
	for _, r := range blockRules {
		if !r.Enabled {
			continue
		}
		if r.Builtin {
			builtinBlocks = append(builtinBlocks, r)
		} else {
			operatorBlocks = append(operatorBlocks, r)
		}
	}
	if rule, _, ok := MatchAssetInterceptRules(operatorBlocks, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	overridden := false
	if rule, _, ok := MatchAssetInterceptRules(builtinBlocks, domains, ips, urls); ok {
		allowedByRoE := false
		if roe.IsActive(now) {
			var boundedAllows []AssetInterceptRule
			for _, ar := range allowRules {
				if IsBoundedOverrideRule(ar) {
					boundedAllows = append(boundedAllows, ar)
				}
			}
			if _, _, matched := MatchAssetInterceptRules(boundedAllows, domains, ips, urls); matched {
				allowedByRoE = true
				overridden = true
			}
		}
		if !allowedByRoE {
			return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
		}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := MatchAssetInterceptRules(allowRules, domains, ips, urls); !ok {
			return AssetGateDecision{Allowed: false, Reason: "Outside the task allowlist scope; testing is not permitted"}
		}
	}
	return AssetGateDecision{Allowed: true, Overridden: overridden}
}

// AssetInterceptHit 描述一个被闸门拒绝的资产（拦截命中 或 不在允许范围）。
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // 可读原因
}

// Describe 返回一条可读的说明：资产信息 + 原因。
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ListAssetInterceptRules 是 *DB 同名方法的透传，让只持有 AssetStore 的调用方
// （如 agent 工具）也能读取规则。
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept 按 id 载入资产，逐个执行「先拦截后允许」闸门判定，返回所有
// 被拒的资产。拦截规则 = 全局 ∪ 任务级 block；允许规则 = 任务级 allow（仅本任务）。
// 无 id 时快速返回。用全局 GetByIDs（不受任务范围过滤）以保证拦截不被 scope 削弱。
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	hits, _, err := s.CheckAssetsInterceptWithAudit(taskID, ids)
	return hits, err
}

// CheckAssetsInterceptWithAudit evaluates task assets against global + task rules
// and returns both blocked assets and any assets allowed via an active RoE override.
func (s *AssetStore) CheckAssetsInterceptWithAudit(taskID int64, ids []int64) (hits []AssetInterceptHit, overridden []AssetInterceptHit, err error) {
	if len(ids) == 0 {
		return nil, nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, nil, err
	}
	var allowRules []AssetInterceptRule
	var roe *TaskRoE
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, nil, err
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
		if r, err := s.GetTaskRoE(taskID); err == nil {
			roe = r
		}
	}
	// 既无拦截规则、也无启用的允许规则 → 无需判定，全部放行。
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		d := EvaluateAssetGateWithRoE(blockRules, allowRules, roe, now, domains, ips, urls)
		if !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		} else if d.Overridden {
			ref := ""
			if roe != nil {
				ref = roe.AuthRef
			}
			overridden = append(overridden, AssetInterceptHit{Asset: a, Reason: "Allowed by RoE override (ref=" + ref + ")"})
		}
	}
	return hits, overridden, nil
}
