package server

import "net/http"

// PlaybookPreset defines a reusable, strictly authorized security assessment methodology
// that operators can pick when creating a new ARTEX task.
type PlaybookPreset struct {
	Key              string   `json:"key"`
	Name             string   `json:"name"`
	Standard         string   `json:"standard"`
	Description      string   `json:"description"`
	RecommendedRoE   string   `json:"recommended_roe_profile"` // conservative | standard | thorough
	SpecialistRoles  []string `json:"specialist_roles"`
	Skills           []string `json:"skills"`
	GoalTemplate     string   `json:"goal_template"`
	Constraints      string   `json:"constraints"`
	CoverageChecklist []string `json:"coverage_checklist"`
}

var builtinPlaybooks = []PlaybookPreset{
	{
		Key:             "web_wstg",
		Name:            "Web App OWASP WSTG v4.2",
		Standard:        "OWASP WSTG v4.2 / Top 10 (2021)",
		Description:     "Comprehensive authorized web application baseline covering TLS/headers, content discovery, auth/session, access control, injection indicators, and verification.",
		RecommendedRoE:  "standard",
		SpecialistRoles: []string{"recon_worker", "webapp_worker", "auth_sso_worker", "cms_worker", "browser_worker", "nuclei_worker", "verifier_worker"},
		Skills:          []string{"web-tls-headers", "cors-csp-audit", "web-content-discovery", "web-app-testing", "cms-framework-audit", "auth-oauth-sso-audit", "nuclei-scan", "playwright-cli", "finding-evidence"},
		GoalTemplate:    "Conduct an authorized, non-destructive OWASP WSTG v4.2 web application security assessment of {target} and produce a verified remediation report with CWE/OWASP/CVSS metadata.",
		Constraints:     "Non-destructive checks only; pause for approval before state-changing requests; route HTTP traffic via ARTEX recording proxy; redact all credentials.",
		CoverageChecklist: []string{
			"WSTG-INFO: Surface & stack fingerprinting",
			"WSTG-CONF: TLS, HSTS, CSP, CORS & security headers",
			"WSTG-ATHN: Auth/OAuth/OIDC/session controls",
			"WSTG-ATHZ: Object & function-level authorization",
			"WSTG-INPV: Safe input validation indicators",
			"WSTG-SESS: Cookie flags & logout invalidation",
		},
	},
	{
		Key:             "api_top10",
		Name:            "API Security Top 10 (2023)",
		Standard:        "OWASP API Top 10 (2023)",
		Description:     "Deep authorized REST, GraphQL, JWT, WebSocket, and gRPC API assessment focusing on authz boundaries, schema exposure, and token hygiene.",
		RecommendedRoE:  "standard",
		SpecialistRoles: []string{"webapp_worker", "auth_sso_worker", "realtime_api_worker", "secrets_worker", "verifier_worker"},
		Skills:          []string{"api-recon", "api-security", "graphql-jwt-audit", "auth-oauth-sso-audit", "websocket-grpc-audit", "mobile-api-audit", "finding-evidence"},
		GoalTemplate:    "Perform an authorized OWASP API Security Top 10 assessment of {target} covering REST/GraphQL/WebSocket/gRPC endpoints, JWT/OAuth hygiene, and BOLA/BFLA boundaries.",
		Constraints:     "Use operator-provided test accounts only; no brute-force, DoS, or token cracking; redact all JWTs and tokens.",
		CoverageChecklist: []string{
			"API1: BOLA / object-level authorization",
			"API2: Broken authentication & JWT/OAuth hygiene",
			"API3: Excessive data exposure & mass assignment",
			"API4: Rate-limit & GraphQL depth controls",
			"API5: BFLA / function-level authorization",
			"API8: Security misconfig, CORS, WS/gRPC posture",
		},
	},
	{
		Key:             "external_asm",
		Name:            "External ASM, DNS & Edge Posture",
		Standard:        "NIST SP 800-115 / PTES Recon",
		Description:     "Low-noise authorized attack-surface discovery, DNS/email security, exposed network services, CDN/WAF hygiene, and origin-IP exposure review.",
		RecommendedRoE:  "conservative",
		SpecialistRoles: []string{"osint_scope_worker", "recon_worker", "service_worker", "cloud_worker", "verifier_worker"},
		Skills:          []string{"bbot-recon", "scopesentry", "dns-audit", "network-service-recon", "web-tls-headers", "waf-cdn-hygiene", "origin-ip-reveal", "cloud-storage-exposure", "finding-evidence"},
		GoalTemplate:    "Map the authorized external attack surface of {target}, audit DNS/SPF/DMARC/DNSSEC, TLS, exposed services, WAF/CDN posture, and origin-IP exposure, and deliver a prioritized hardening report.",
		Constraints:     "Low-noise rate-limited discovery only; no blind ASN scans, no subdomain takeover claims, no destructive NSE scripts.",
		CoverageChecklist: []string{
			"Subdomain & asset inventory",
			"DNS records, AXFR, DNSSEC, SPF/DMARC/CAA",
			"TCP service/version exposure baseline",
			"TLS chain, protocols & HSTS",
			"WAF/CDN & origin lockdown review",
			"Referenced cloud storage ACL checks",
		},
	},
	{
		Key:             "cloud_iac_k8s",
		Name:            "Cloud, IaC, K8s & CI/CD Audit",
		Standard:        "CIS Benchmarks / OWASP CI/CD Top 10",
		Description:     "Read-only authorized posture review of cloud storage, Terraform/CloudFormation/Bicep, Kubernetes/Docker manifests, and CI/CD pipelines.",
		RecommendedRoE:  "conservative",
		SpecialistRoles: []string{"cloud_worker", "iac_k8s_worker", "secrets_worker", "sast_worker", "verifier_worker"},
		Skills:          []string{"cloud-storage-exposure", "iac-cloud-posture", "kubernetes-container-audit", "cicd-pipeline-audit", "supply-chain-sbom", "secrets-hygiene", "finding-evidence"},
		GoalTemplate:    "Audit authorized cloud/edge configs, IaC templates, container/Kubernetes manifests, and CI/CD workflows at {target} strictly read-only, ingesting scanner JSON via ingest_scan_output.",
		Constraints:     "Read-only checks only; never modify clusters, trigger live CI jobs, bulk-download storage objects, or expose raw secrets.",
		CoverageChecklist: []string{
			"Storage bucket/container ACL hygiene",
			"IaC ingress, IAM & encryption checks",
			"Container non-root/capability hardening",
			"CI/CD SHA pinning & secret scoping",
			"Exposed credentials scan (redacted)",
		},
	},
	{
		Key:             "whitebox_supply_chain",
		Name:            "White-Box SAST, Secrets & SBOM",
		Standard:        "OWASP ASVS / SLSA / CycloneDX",
		Description:     "Authorized source code audit, secret scanning, SBOM generation, dependency CVE triage, third-party code review, and patch-diff analysis.",
		RecommendedRoE:  "standard",
		SpecialistRoles: []string{"sast_worker", "secrets_worker", "iac_k8s_worker", "verifier_worker", "purple_team_worker"},
		Skills:          []string{"codeaudit", "gsc-sast", "secrets-hygiene", "supply-chain-sbom", "third-party-code-review", "patch-diff", "purple-team-validation", "executive-reporting"},
		GoalTemplate:    "Perform a white-box security audit, redacted secrets scan, CycloneDX SBOM inventory, and dependency CVE triage for authorized repository {target}.",
		Constraints:     "Offline/static review only; redact every secret match; never test discovered keys against third-party live APIs.",
		CoverageChecklist: []string{
			"Trust boundaries & authz code paths",
			"Injection / SSRF / deserialization sinks",
			"SBOM & Reachable Critical/High CVEs",
			"Redacted secrets scan",
			"Remediation patch & detection notes",
		},
	},
	{
		Key:             "full_enterprise_swarm",
		Name:            "Full Enterprise 17-Worker Swarm",
		Standard:        "PTES + OWASP WSTG + NIST SP 800-115 + CVSS v4.0",
		Description:     "Complete wave-gated Wave 0–6 autonomous Swarm across all 17 specialist roles: discovery, edge/cloud/IaC, web/API/auth/realtime, safe screening, CVE intel, auto-verification, purple-team mapping, remediation tracking, and executive reporting.",
		RecommendedRoE:  "thorough",
		SpecialistRoles: []string{
			"osint_scope_worker", "recon_worker", "service_worker", "cloud_worker", "iac_k8s_worker",
			"webapp_worker", "cms_worker", "auth_sso_worker", "realtime_api_worker", "browser_worker",
			"nuclei_worker", "secrets_worker", "sast_worker", "cve_intel_worker", "verifier_worker",
			"purple_team_worker", "remediation_worker",
		},
		Skills: []string{
			"red-team-planner", "bbot-recon", "scopesentry", "dns-audit", "origin-ip-reveal", "network-service-recon",
			"web-tls-headers", "cors-csp-audit", "waf-cdn-hygiene", "cloud-storage-exposure", "web-content-discovery",
			"api-recon", "api-security", "graphql-jwt-audit", "auth-oauth-sso-audit", "websocket-grpc-audit",
			"mobile-api-audit", "web-app-testing", "cms-framework-audit", "playwright-cli", "nuclei-scan",
			"secrets-hygiene", "supply-chain-sbom", "kubernetes-container-audit", "iac-cloud-posture", "cicd-pipeline-audit",
			"codeaudit", "gsc-sast", "third-party-code-review", "patch-diff", "finding-evidence",
			"cve-intelligence", "cvss-epss-scoring", "vulnerability-correlation", "ecosystem-cve-audit",
			"remediation-tracking", "detection-telemetry-audit", "llm-ai-mcp-audit",
			"purple-team-validation", "executive-reporting",
		},
		GoalTemplate: "Run a complete Wave 0–6 authorized, non-destructive 17-specialist Swarm assessment of {target}. Use ingest_scan_output for scanner files, enrich CVEs/SBOMs via cve_intel_worker, auto-verify all Critical/High findings via verify_finding, enrich with CWE/OWASP/CVSS/ATT&CK/detection guidance via purple_team_worker, track patches via remediation_worker, and prepare executive Markdown/SARIF 2.1.0/HTML exports.",
		Constraints:  "Strictly within scope and task_roe; non-destructive only; pause for operator approval on intrusive checks; mandatory secret redaction (ARTEX_REDACT_SECRETS=1); exclude edr-bypass-re.",
		CoverageChecklist: []string{
			"Wave 0: Scope, RoE, toolcheck & MCP preflight",
			"Wave 1: ASM & DNS/TLS/subdomain discovery",
			"Wave 2: Services, WAF/CDN, cloud & IaC/K8s",
			"Wave 3: Web, CMS, API, Auth/SSO, WS/gRPC & browser",
			"Wave 4: Safe nuclei, redacted secrets & SAST/SBOM",
			"Wave 5: Independent verifier_worker confirmation",
			"Wave 6: Purple-team mapping & executive reports",
		},
	},
	{
		Key:             "cve_vuln_intel_lifecycle",
		Name:            "Full 01–100 CVE Intelligence & Remediation Lifecycle",
		Standard:        "NIST SP 800-115 + CVSS v4.0 + EPSS + CISA KEV + CycloneDX",
		Description:     "End-to-end 17-specialist automated CVE discovery, multi-source vulnerability intelligence (NVD, CVE.org, KEV, OSV.dev, GHSA, EPSS), Autumn Risk scoring, SBOM/multi-ecosystem analysis, verification, remediation tracking, and Final CVE Assessment Report (01–100).",
		RecommendedRoE:  "thorough",
		SpecialistRoles: []string{
			"osint_scope_worker", "recon_worker", "service_worker", "cloud_worker", "iac_k8s_worker",
			"webapp_worker", "cms_worker", "auth_sso_worker", "realtime_api_worker", "browser_worker",
			"nuclei_worker", "secrets_worker", "sast_worker", "cve_intel_worker", "verifier_worker",
			"purple_team_worker", "remediation_worker",
		},
		Skills: []string{
			"asset-inventory-classification", "cve-intelligence", "cvss-epss-scoring",
			"vulnerability-correlation", "remediation-tracking", "ecosystem-cve-audit",
			"supply-chain-sbom", "dns-audit", "network-service-recon", "web-tls-headers",
			"nuclei-scan", "finding-evidence", "purple-team-validation", "executive-reporting",
		},
		GoalTemplate: "Run the full 01–100 automated CVE discovery, vulnerability intelligence (NVD/CVE.org/KEV/OSV/GHSA/EPSS), Autumn severity assessment, SBOM & multi-ecosystem audit, safe verification, remediation tracking, and Final CVE Assessment Report (cve_final) for authorized target {target}.",
		Constraints:  "Strictly authorized, non-destructive defensive assessment only; no exploit execution or credential brute-forcing; mandatory secret redaction; untrusted-data framing on all target and advisory outputs.",
		CoverageChecklist: []string{
			"01-03: Pre-engagement, Scope & RoE verification",
			"04-21: Recon, OS/version/CPE discovery & asset classification",
			"22-30: Multi-layer vulnerability, container, dependency & config scanning",
			"31-52: NVD/CVE.org/KEV/OSV/GHSA/EPSS, CVSS v3.1/v4.0, Autumn Score, dedup & FP analysis",
			"53-65: Safe verification, exposure, KEV & zero-day prioritization",
			"66-77: Patch availability, backport check, compensating controls & CVE retesting",
			"78-100: SBOM, multi-ecosystem analysis, dashboard & Final CVE Assessment Report (cve_final)",
		},
	},
	{
		Key:             "authorized_lifecycle_v2",
		Name:            "Authorized 6-Phase Lifecycle v2 (Proof, Exposure Paths & Remediation)",
		Standard:        "PTES + OWASP WSTG v4.2 + NIST SP 800-115 + CVSS v4.0 + EPSS/KEV",
		Description:     "Structured 6-phase authorized assessment lifecycle with mandatory rationale, non-destructive fallback, explicit safe assumptions, risk_gate controls, SHA-256 proof grading, read-only likelihood × impact exposure-path modeling, and immutable remediation reporting.",
		RecommendedRoE:  "standard",
		SpecialistRoles: []string{
			"osint_scope_worker", "recon_worker", "service_worker", "cloud_worker", "iac_k8s_worker",
			"webapp_worker", "cms_worker", "auth_sso_worker", "realtime_api_worker", "browser_worker",
			"nuclei_worker", "secrets_worker", "sast_worker", "cve_intel_worker", "verifier_worker",
			"purple_team_worker", "remediation_worker",
		},
		Skills: []string{
			"red-team-planner", "bbot-recon", "dns-audit", "network-service-recon", "web-tls-headers",
			"cors-csp-audit", "waf-cdn-hygiene", "web-content-discovery", "api-recon", "api-security",
			"auth-oauth-sso-audit", "cms-framework-audit", "nuclei-scan", "secrets-hygiene",
			"supply-chain-sbom", "cve-intelligence", "cvss-epss-scoring", "vulnerability-correlation",
			"finding-evidence", "purple-team-validation", "remediation-tracking", "executive-reporting",
		},
		GoalTemplate: "Execute the authorized, non-destructive 6-phase lifecycle (Recon -> Enumeration -> Vulnerability & CVE Analysis -> Non-Destructive Verification -> Read-Only Exposure-Path Ranking -> Evidence-Backed Reporting) for {target}. Populate rationale, fallback, assumptions, and risk_gate on every intent; pause for approval on requires_approval actions; prioritize choke-point remediation by likelihood × impact.",
		Constraints:  "Strictly within authorized scope and task_roe; zero exploit payload execution, zero lateral movement, zero credential reuse or pivoting; mandatory secret redaction (ARTEX_REDACT_SECRETS=1); reject destructive_blocked intents.",
		CoverageChecklist: []string{
			"Phase 1 (W0-W1): Preflight, RoE, seeded hypotheses, passive OSINT, DNS & tech fingerprinting",
			"Phase 2 (W2-W3): Rate-limited service, edge, web, API & auth surface mapping",
			"Phase 3 (W4): Safe nuclei/SAST/SBOM/secrets + NVD/CVE.org/KEV/OSV/GHSA/EPSS correlation",
			"Phase 4 (W5): Non-destructive verifier_worker proof confirmation (risk_gate + SHA-256 hash)",
			"Phase 5 (W6): Read-only likelihood × impact exposure-path & choke-point ranking (no live chaining)",
			"Phase 6 (W6): Immutable report snapshot (MD/HTML/SARIF/JSON) with assumptions & fallback log",
		},
	},
}

func (s *Server) listPlaybooks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"playbooks": builtinPlaybooks,
	})
}
