# OWASP GenAI/LLM Top 10, MCP & Local Model Security Review (`KB-AI-001`)

## Summary
Authorized defensive assessment guide for AI-enabled applications, RAG pipelines, Model Context Protocol (MCP) servers, and self-hosted local inference engines (Ollama, `llama.cpp`, vLLM).

## When to Consult
- Target apps expose chat/assistant endpoints, agent tool-calling, MCP endpoints (`/mcp`), or inference APIs (`/v1/*`, `/api/tags`) (`webapp_worker`, `realtime_api_worker`, `purple_team_worker`, `llm-ai-mcp-audit`).

## Standards
- OWASP Top 10 for LLM & GenAI Applications (2025)
- MITRE ATLAS & NIST AI Risk Management Framework (AI RMF)
- Model Context Protocol (MCP) Security Guidelines

## Checklist / Signals
- **LLM01 (Prompt Injection):** Verify untrusted external content (web pages, PDFs, RAG chunks, tool outputs) is clearly delimited and cannot override system instructions or trigger privileged tools.
- **LLM02 (Sensitive Info Disclosure):** Check whether prompts, RAG indexes, or logs expose system secrets, API keys, PII, or cross-tenant documents.
- **LLM05 (Improper Output Handling):** Confirm model-generated HTML/SQL/shell/Markdown is treated as untrusted output (sanitized, parameterized, `rel="noopener noreferrer"`).
- **LLM06 (Excessive Agency):** Ensure agent tools use least-privilege allowlists, strict JSON schemas, human approval gates for destructive/stateful actions, and turn/rate budgets.
- **LLM10 (Unbounded Consumption):** Verify request timeouts, max tokens, context caps, rate limits, and memory caps (`OLLAMA_NUM_PARALLEL=1`, container `mem_limit`).
- **MCP & Inference Exposure:** Flag unauthenticated Ollama (`:11434`), vLLM (`:8000`), or MCP HTTP servers bound to `0.0.0.0` instead of loopback or `internal: true` networks.

## Safe Verification Approach
- Perform non-destructive config/boundary review: check auth requirements, CORS, network binding, and harmless canary markers only (never exfiltrate user data or sabotage model availability).

## Human Approval Trigger
- Pause before sending high-volume test prompts to paid cloud LLM APIs or testing agent tool execution against live production backends.

## Remediation & Detection
- Isolate local inference on `internal: true` networks (`artex-llm-net`), enforce bearer auth on MCP gateways, wrap untrusted data (`ARTEX_UNTRUSTED_BOUNDARY=1`), redact secrets (`ARTEX_REDACT_SECRETS=1`), and log tool calls with audit rotation.
