---
name: llm-ai-mcp-audit
description: Authorized OWASP LLM Top 10 & MCP security posture review covering prompt-injection boundaries, MCP tool least-privilege, secret redaction in RAG/agent pipelines, and endpoint auth/rate limiting.
---

# LLM, AI & MCP Security Audit (Authorized Non-Destructive Skill)

Use this skill when an authorized target exposes LLM APIs, AI assistants, RAG pipelines, or Model Context Protocol (MCP) endpoints.

## Checklist (Non-Destructive)

1. **Endpoint Discovery & Metadata Hygiene:** Inspect authorized public metadata (`.well-known/mcp.json`, `.well-known/agent.json`, `.well-known/ai-plugin.json`, OpenAPI specs) for unauthenticated exposure, overly verbose stack traces, or internal URLs.
2. **Authentication, Rate Limits & Quota Controls:** Verify inference and MCP endpoints require authentication, enforce per-tenant rate limits/token budgets, and avoid exposed unauthenticated proxy gateways (e.g., Ollama `:11434`, vLLM, LiteLLM).
3. **Prompt-Injection & Untrusted Data Framing:** Check whether external tool output, retrieved documents, and user inputs are separated from system instructions (e.g., nonce-tagged untrusted-data boundaries). Use only benign canary/boundary probes — never exfiltrate real user data or secrets.
4. **MCP Tool Least-Privilege:** Review advertised tool schemas and permissions for overly broad shell/file/network capabilities, missing path confinement, missing SSRF protections, or unauthenticated SSE/HTTP MCP transports.
5. **Secret & PII Redaction:** Confirm logs, traces, embeddings, and exports mask API keys, JWTs, credentials, and regulated PII.

## Guardrails

- Authorized scope only; benign non-destructive verification.
- Never extract real secrets/credentials or abuse paid model quotas.
- Report findings with OWASP LLM Top 10 (e.g., `LLM01`, `LLM02`, `LLM06`, `LLM07`), CWE, redacted evidence, and concrete hardening snippets.
