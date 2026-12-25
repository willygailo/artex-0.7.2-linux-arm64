package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/brain"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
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

// PreflightWaveStep summarizes one read-only planned wave shown to the operator before launch.
type PreflightWaveStep struct {
	Wave             int      `json:"wave"`
	Name             string   `json:"name"`
	Roles            []string `json:"roles"`
	Skills           []string `json:"skills"`
	RequiresApproval bool     `json:"requires_approval"`
	ReadOnly         bool     `json:"read_only"`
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
	DraftWavePlan           []PreflightWaveStep     `json:"draft_wave_plan,omitempty"`
	InitialHypotheses       []string                `json:"initial_hypotheses,omitempty"`
	ApprovalGates           []string                `json:"approval_gates,omitempty"`
	Assumptions             []string                `json:"assumptions,omitempty"`
	FallbackDefaults        []string                `json:"fallback_defaults,omitempty"`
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
	resp.DraftWavePlan = buildDraftWavePlan(resp.Targets)
	resp.InitialHypotheses = buildInitialHypotheses(resp.Targets)
	resp.ApprovalGates = []string{
		"Human approval required before any active probe beyond conservative rate limits",
		"Human approval required before any state-changing HTTP method or authenticated A/B account test",
		"New subdomains/subnets outside initial ScopeGuard allowlist remain third_party_intel until approved",
		"Secrets stay redacted offline (ARTEX_REDACT_SECRETS=1); zero credential brute-force or lateral movement",
	}
	resp.Assumptions = buildDefaultAssumptions(resp.Targets)
	resp.FallbackDefaults = []string{
		"Missing binary (command not found) -> run artex-toolcheck and pivot to installed alternative (subfinder/dig, curl/httpx, naabu/nmap -sT, ripgrep/gitleaks)",
		"Rate limit (HTTP 429) -> reduce concurrency, back off, and pivot to passive DNS/OSINT or offline CVE correlation",
		"WAF/CDN block (HTTP 403) -> stop repeating identical requests; pivot to TLS/header/DNS baseline and authorized origin review",
		"Timeout/refused -> record structured negative fact (confidence=observed) and execute the intent's declared read-only fallback",
	}
	return resp
}

func buildDefaultAssumptions(targets []PreflightTargetResult) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add("Authorized non-destructive assessment strictly inside operator-confirmed scope; no exploit payload execution or lateral movement.")
	add("Conservative rate pacing applied unless operator explicitly approves a different task_roe profile.")
	for _, t := range targets {
		switch t.Kind {
		case "url":
			if !strings.Contains(strings.TrimPrefix(strings.TrimPrefix(t.Normalized, "https://"), "http://"), ":") {
				add("Default scheme port assumed (80 for http, 443 for https) when URL omits an explicit port.")
			}
		case "domain":
			add("Subdomain discovery stays anchored to the authorized apex domain; external CNAME targets remain third_party_intel.")
		case "ip", "cidr":
			add("Unprivileged TCP connect discovery (-sT -sV) assumed over raw SYN scans inside restricted container runtimes.")
		}
	}
	return out
}

func buildDraftWavePlan(targets []PreflightTargetResult) []PreflightWaveStep {
	hasNet, hasWeb, hasDomain := false, false, false
	for _, t := range targets {
		switch t.Kind {
		case "ip", "cidr":
			hasNet = true
		case "url":
			hasWeb = true
		case "domain":
			hasDomain = true
		}
	}
	steps := []PreflightWaveStep{
		{Wave: 0, Name: "Preflight, RoE & Brain KB Hypotheses", Roles: []string{"planner"}, Skills: []string{"red-team-planner", "contact-metadata-hygiene"}, RequiresApproval: false, ReadOnly: true},
	}
	if hasDomain || hasWeb {
		steps = append(steps, PreflightWaveStep{Wave: 1, Name: "Passive Recon, DNS & Public Metadata", Roles: []string{"osint_scope_worker", "recon_worker"}, Skills: []string{"dns-audit", "contact-metadata-hygiene", "bbot-recon"}, RequiresApproval: false, ReadOnly: true})
	}
	if hasNet || hasDomain || hasWeb {
		steps = append(steps, PreflightWaveStep{Wave: 2, Name: "Service, SSH/FTP/SMB, DB & Edge Posture", Roles: []string{"service_worker", "cloud_worker", "iac_k8s_worker"}, Skills: []string{"network-service-recon", "ssh-ftp-smb-posture", "database-exposure-audit", "waf-cdn-hygiene"}, RequiresApproval: true, ReadOnly: true})
	}
	if hasWeb || hasDomain {
		steps = append(steps, PreflightWaveStep{Wave: 3, Name: "Web, TLS, API & Auth Hygiene", Roles: []string{"webapp_worker", "auth_sso_worker", "browser_worker"}, Skills: []string{"web-tls-headers", "web-content-discovery", "api-security", "auth-oauth-sso-audit"}, RequiresApproval: true, ReadOnly: true})
	}
	steps = append(steps,
		PreflightWaveStep{Wave: 4, Name: "Targeted Safe Screening, Secrets & CVE Intel", Roles: []string{"nuclei_worker", "secrets_worker", "sast_worker", "cve_intel_worker"}, Skills: []string{"nuclei-scan", "secrets-hygiene", "supply-chain-sbom", "cve-intelligence"}, RequiresApproval: true, ReadOnly: true},
		PreflightWaveStep{Wave: 5, Name: "Independent Proof Verification", Roles: []string{"verifier_worker"}, Skills: []string{"finding-evidence"}, RequiresApproval: true, ReadOnly: true},
		PreflightWaveStep{Wave: 6, Name: "Exposure-Path Choke Points & Remediation Report", Roles: []string{"purple_team_worker", "remediation_worker"}, Skills: []string{"purple-team-validation", "remediation-tracking", "executive-reporting"}, RequiresApproval: false, ReadOnly: true},
	)
	return steps
}

func buildInitialHypotheses(targets []PreflightTargetResult) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, t := range targets {
		switch t.Kind {
		case "domain":
			add("[dns] Verify DNSSEC, CAA, SPF/DMARC/MTA-STS, and dangling CNAME hygiene")
			add("[firewall] Verify TLS 1.2/1.3, HSTS, edge header posture, and origin isolation")
			add("[files] Check public /.well-known/security.txt and unintended config/sourcemap exposure (redacted)")
		case "url":
			add("[firewall] Audit HTTP->HTTPS redirect, CSP/CORS, cookie flags, and rate limiting")
			add("[process] Review API/authz boundaries (OWASP API Top 10 / WSTG) using non-destructive checks")
		case "ip", "cidr":
			add("[process] Inventory listening TCP services (unprivileged -sT -sV) and SSH/FTP/SMB banner posture")
			add("[db] Check whether DB/cache ports (5432/3306/6379/27017) are publicly reachable without TLS/auth")
		}
	}
	return out
}

func parsePreflightHypothesis(raw string) (layer, title string) {
	s := strings.TrimSpace(guard.RedactSecrets(raw))
	layer = surface.LayerProcess
	title = s
	if strings.HasPrefix(s, "[") {
		if idx := strings.Index(s, "]"); idx > 1 {
			cand := strings.TrimSpace(s[1:idx])
			if norm, ok := brain.NormalizeSurfaceLayer(cand); ok {
				layer = norm
				title = strings.TrimSpace(s[idx+1:])
			}
		}
	}
	return layer, title
}

// persistPreflightArtifacts seeds preflight hypotheses (deduplicated) into
// planning_hypotheses and records the draft wave plan, approval gates, default
// assumptions, and fallback rules as an initial exploration fact node.
func (s *Server) persistPreflightArtifacts(ctx context.Context, t *Task, pf *PreflightResponse) {
	if s == nil || t == nil || pf == nil {
		return
	}
	if s.m != nil && s.m.pg != nil && len(pf.InitialHypotheses) > 0 {
		if tid, err := strconv.ParseInt(t.ID, 10, 64); err == nil && tid > 0 {
			store := brain.NewStore(s.m.pg)
			existing, _ := store.ListHypotheses(ctx, tid, "", 200)
			seen := make(map[string]bool, len(existing))
			for _, h := range existing {
				seen[strings.ToLower(h.SurfaceLayer+"|"+strings.TrimSpace(h.Title))] = true
			}
			for _, raw := range pf.InitialHypotheses {
				layer, title := parsePreflightHypothesis(raw)
				if title == "" {
					continue
				}
				key := strings.ToLower(layer + "|" + title)
				if seen[key] {
					continue
				}
				seen[key] = true
				score := brain.ScoreHypothesisPriority(layer, "external", "medium", false, 0, "inferred", "")
				if _, cerr := store.CreateHypothesis(ctx, brain.Hypothesis{
					TaskID:        tid,
					Title:         title,
					SurfaceLayer:  layer,
					WeakspotClass: "preflight_baseline",
					Rationale:     "Seeded automatically from Smart Target Drop preflight analysis.",
					PriorityScore: score,
					Confidence:    "inferred",
					Status:        "brainstormed",
					CreatedBy:     "preflight",
				}); cerr != nil {
					log.Printf("[preflight] failed to seed hypothesis for task #%s: %v", t.ID, cerr)
				}
			}
		}
	}
	if t.Store != nil {
		redactedAssumptions := make([]string, 0, len(pf.Assumptions))
		for _, a := range pf.Assumptions {
			if clean := strings.TrimSpace(guard.RedactSecrets(a)); clean != "" {
				redactedAssumptions = append(redactedAssumptions, clean)
			}
		}
		redactedFallbacks := make([]string, 0, len(pf.FallbackDefaults))
		for _, fb := range pf.FallbackDefaults {
			if clean := strings.TrimSpace(guard.RedactSecrets(fb)); clean != "" {
				redactedFallbacks = append(redactedFallbacks, clean)
			}
		}
		payload := map[string]any{
			"summary": fmt.Sprintf("Preflight bootstrap: playbook=%s, %d wave(s), %d initial hypothesis/es, %d approval gate(s), %d default assumption(s).",
				pf.RecommendedPlaybook, len(pf.DraftWavePlan), len(pf.InitialHypotheses), len(pf.ApprovalGates), len(redactedAssumptions)),
			"source":            "preflight",
			"playbook":          pf.RecommendedPlaybook,
			"draft_wave_plan":   pf.DraftWavePlan,
			"approval_gates":    pf.ApprovalGates,
			"assumptions":       redactedAssumptions,
			"fallback_defaults": redactedFallbacks,
		}
		if _, ferr := t.Store.AddNode("fact", payload, 0, "observed", "preflight", nil); ferr != nil {
			log.Printf("[preflight] failed to persist preflight bootstrap fact for task #%s: %v", t.ID, ferr)
		}
	}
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
