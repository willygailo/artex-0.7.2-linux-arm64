package server

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/surface"
)

// PreflightTargetResult describes one normalized target entry and its scope/RoE verdict.
type PreflightTargetResult struct {
	Raw          string   `json:"raw"`
	Normalized   string   `json:"normalized"`
	Kind         string   `json:"kind"` // url | domain | ip | cidr | invalid
	IsPrivate    bool     `json:"is_private,omitempty"`
	Decision     string   `json:"decision"` // allowed | requires_roe | blocked | invalid
	Reason       string   `json:"reason,omitempty"`
	SurfaceHints []string `json:"surface_hints,omitempty"`
}

// PreflightResponse is returned by POST /api/tasks/preflight.
type PreflightResponse struct {
	Targets                 []PreflightTargetResult `json:"targets"`
	RecommendedPlaybook     string                  `json:"recommended_playbook"`
	RecommendedRoles        []string                `json:"recommended_roles"`
	RecommendedSkills       []string                `json:"recommended_skills"`
	RecommendedRoEProfile   string                  `json:"recommended_roe_profile"`
	SuggestedScope          []string                `json:"suggested_scope"`
	RequiresRoEConfirmation bool                    `json:"requires_roe_confirmation"`
	HasBlockedTargets       bool                    `json:"has_blocked_targets"`
	HasInvalidTargets       bool                    `json:"has_invalid_targets"`
	Warnings                []string                `json:"warnings,omitempty"`
	PreflightChecklist      []string                `json:"preflight_checklist"`
}

func splitTargetTokens(raw string) []string {
	repl := strings.NewReplacer(",", "\n", ";", "\n", " ", "\n", "\t", "\n")
	parts := strings.Split(repl.Replace(raw), "\n")
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if tok == "" || seen[strings.ToLower(tok)] {
			continue
		}
		seen[strings.ToLower(tok)] = true
		out = append(out, tok)
	}
	return out
}

func classifyTargetToken(raw string) (normalized, kind, domain, ipStr, urlStr string, isPrivate bool) {
	tok := strings.TrimSpace(raw)
	if tok == "" {
		return "", "invalid", "", "", "", false
	}
	if strings.HasPrefix(strings.ToLower(tok), "http://") || strings.HasPrefix(strings.ToLower(tok), "https://") {
		u, err := url.Parse(tok)
		if err != nil || u.Hostname() == "" {
			return tok, "invalid", "", "", "", false
		}
		host := strings.ToLower(u.Hostname())
		if parsed := net.ParseIP(host); parsed != nil {
			return u.String(), "url", "", parsed.String(), u.String(), isPrivateOrLoopbackIP(parsed)
		}
		return u.String(), "url", host, "", u.String(), false
	}
	if ip, ipnet, err := net.ParseCIDR(tok); err == nil {
		return ipnet.String(), "cidr", "", ip.String(), "", isPrivateOrLoopbackIP(ip)
	}
	if parsed := net.ParseIP(tok); parsed != nil {
		return parsed.String(), "ip", "", parsed.String(), "", isPrivateOrLoopbackIP(parsed)
	}
	host := tok
	if h, _, err := net.SplitHostPort(tok); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if strings.Contains(host, ".") && !strings.ContainsAny(host, "/\\ ") {
		labels := strings.Split(host, ".")
		tld := labels[len(labels)-1]
		if len(tld) >= 2 && len(tld) <= 24 {
			return host, "domain", host, "", "", false
		}
	}
	return tok, "invalid", "", "", "", false
}

func isPrivateOrLoopbackIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func surfaceHintsForKind(kind, normalized string) []string {
	low := strings.ToLower(normalized)
	switch kind {
	case "url":
		if strings.Contains(low, "/api") || strings.Contains(low, "graphql") || strings.Contains(low, "grpc") || strings.Contains(low, "ws") {
			return []string{surface.LayerFirewall, surface.LayerProcess, surface.LayerDB, surface.LayerFiles}
		}
		return []string{surface.LayerDNS, surface.LayerFirewall, surface.LayerProcess, surface.LayerFiles}
	case "cidr", "ip":
		return []string{surface.LayerFirewall, surface.LayerDB, surface.LayerProcess}
	case "domain":
		return []string{surface.LayerDNS, surface.LayerFirewall, surface.LayerProcess, surface.LayerFiles}
	default:
		return nil
	}
}

func recommendPlaybookForTargets(results []PreflightTargetResult, requested string) PlaybookPreset {
	if req := strings.TrimSpace(requested); req != "" {
		for _, pb := range builtinPlaybooks {
			if pb.Key == req {
				return pb
			}
		}
	}
	hasURL, hasAPI, hasNet := false, false, false
	for _, r := range results {
		low := strings.ToLower(r.Normalized)
		switch r.Kind {
		case "url":
			hasURL = true
			if strings.Contains(low, "/api") || strings.Contains(low, "graphql") || strings.Contains(low, "swagger") || strings.Contains(low, "openapi") {
				hasAPI = true
			}
		case "ip", "cidr":
			hasNet = true
		}
	}
	key := "full_enterprise_swarm"
	switch {
	case hasAPI && !hasNet:
		key = "api_top10"
	case hasURL && !hasNet:
		key = "web_wstg"
	case hasNet && !hasURL:
		key = "cve_vuln_intel_lifecycle"
	}
	for _, pb := range builtinPlaybooks {
		if pb.Key == key {
			return pb
		}
	}
	return builtinPlaybooks[0]
}

// evaluatePreflight runs read-only normalization, intercept/RoE checks, and playbook routing.
func evaluatePreflight(rawTarget, requestedPlaybook string, globalRules []db.AssetInterceptRule) PreflightResponse {
	tokens := splitTargetTokens(rawTarget)
	var blockRules []db.AssetInterceptRule
	for _, r := range globalRules {
		// Global asset_intercept_rules store Action=="" to mean "block"; task rules use "block" or "allow".
		if r.Enabled && !strings.EqualFold(strings.TrimSpace(r.Action), "allow") {
			blockRules = append(blockRules, r)
		}
	}

	resp := PreflightResponse{
		Targets:            make([]PreflightTargetResult, 0, len(tokens)),
		SuggestedScope:     make([]string, 0, len(tokens)),
		PreflightChecklist: []string{
			"Confirm written authorization and exact scope boundaries before launch",
			"Check task_roe fields (Client, Ref, Approver, Expiry) when targeting .gov/.edu or restricted hosts",
			"Verify active LLM profile chain and recording proxy (:8788)",
			"Start with non-destructive Wave 0-1 discovery before deeper Wave 2-4 checks",
		},
	}

	now := time.Now()
	seenKind := map[string]bool{}
	for _, tok := range tokens {
		norm, kind, dom, ipStr, urlStr, isPriv := classifyTargetToken(tok)
		tr := PreflightTargetResult{
			Raw:          tok,
			Normalized:   norm,
			Kind:         kind,
			IsPrivate:    isPriv,
			SurfaceHints: surfaceHintsForKind(kind, norm),
		}
		if kind == "invalid" {
			tr.Decision = "invalid"
			tr.Reason = "Expected a valid URL (http/https), domain, IPv4/IPv6, or CIDR."
			resp.HasInvalidTargets = true
			resp.Targets = append(resp.Targets, tr)
			continue
		}
		seenKind[kind] = true
		resp.SuggestedScope = append(resp.SuggestedScope, norm)

		if isPriv {
			resp.Warnings = append(resp.Warnings, "Private/loopback target detected ("+norm+"): ensure it is an authorized internal/lab asset.")
		}

		var doms, ips, urls []string
		if dom != "" {
			doms = append(doms, dom)
		}
		if ipStr != "" {
			ips = append(ips, ipStr)
		}
		if urlStr != "" {
			urls = append(urls, urlStr)
		}
		dec := db.EvaluateAssetGateWithRoE(blockRules, nil, nil, now, doms, ips, urls)
		if !dec.Allowed {
			tr.Decision = "requires_roe"
			tr.Reason = dec.Reason + " — provide active RoE metadata and an exact allowlist rule before starting."
			resp.RequiresRoEConfirmation = true
			resp.HasBlockedTargets = true
		} else {
			tr.Decision = "allowed"
			tr.Reason = "Passed built-in intercept rules; operator authorization confirmation still required."
		}
		resp.Targets = append(resp.Targets, tr)
	}

	if len(seenKind) > 1 {
		resp.Warnings = append(resp.Warnings, "Mixed target types detected; recommended Swarm will run multi-layer discovery.")
	}
	if len(tokens) == 0 {
		resp.HasInvalidTargets = true
		resp.Warnings = append(resp.Warnings, "Drop at least one authorized URL, IP, CIDR, or domain.")
	}

	pb := recommendPlaybookForTargets(resp.Targets, requestedPlaybook)
	resp.RecommendedPlaybook = pb.Key
	resp.RecommendedRoles = pb.SpecialistRoles
	resp.RecommendedSkills = pb.Skills
	resp.RecommendedRoEProfile = pb.RecommendedRoE

	if len(resp.RecommendedRoles) == 0 {
		for _, r := range agent.SwarmRoles() {
			resp.RecommendedRoles = append(resp.RecommendedRoles, r.Key)
		}
	}
	return resp
}

func (s *Server) taskPreflight(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target      string `json:"target"`
		PlaybookKey string `json:"playbook_key"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	var rules []db.AssetInterceptRule
	if s.m != nil && s.m.assets != nil {
		rules, _ = s.m.assets.ListAssetInterceptRules()
	}
	writeJSON(w, http.StatusOK, evaluatePreflight(req.Target, req.PlaybookKey, rules))
}
