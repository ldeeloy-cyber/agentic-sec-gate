# Threat model and control traceability

## Assets and trust boundaries

1. Untrusted source, PR metadata, YAML/JSON, model outputs and tool descriptions -> static scanner. Parse only; no fixture execution. File limits, AST budget, duplicate-key checks and secret redaction.
2. Trusted policy, registry and exceptions -> governance. Independent approval is required; declared version/digest metadata must be verified against actual package provenance before production.
3. Agent credentials and untrusted arguments -> Gateway. Role/scope/tenant validation, typed tool arguments, allowlist and approval. Registered Python handlers are trusted; same-process arbitrary code can bypass the gateway.
4. Separate approver -> request digest and action summary. One-time, expiring, tenant-bound approval. Operator has global kill-switch privileges.
5. Reports -> dashboard. Aggregated only; local API, token auth and in-memory separation. No production multi-instance or external audit sink.
6. Provider metadata -> adapters. Explicit operator-supplied HTTPS origins, verified TLS, no redirects/proxy inheritance, response size cap, minimal projection. Operator/network allowlists required; no secrets API.
7. Candidate PR -> trusted Git blob scan. Read only, no checkout of candidate source in this job; workflow changes require independent enforcement. Base policy is a trust anchor.

## OWASP Agentic Applications 2026

| Risk | Current coverage | Residual gap |
| --- | --- | --- |
| ASI01 Goal Hijack | Static taint indicators, separated instruction fixtures | Real model evaluation |
| ASI02 Tool Misuse | Gateway scopes and argument policy | External mediation and complete tool schema coverage |
| ASI03 Identity and Privilege Abuse | Inventory, expiry, permissions, agent/tenant binding | Workload federation, credential rotation, provider effective-policy evaluation |
| ASI04 Agentic Supply Chain | MCP registry drift, pinned CI Actions, BOM | Artifact verification of MCP packages, complete AI/ML-BOM |
| ASI05 Unexpected Code Execution | Static execution sink checks, local registered handlers | OS sandbox and non-bypassable process boundary |
| ASI06 Memory and Context Poisoning | RAG transport checks, tenant-bound synthetic retrieval | Real memory integrity, document provenance, poisoning evaluation |
| ASI07 Insecure Inter-Agent Communication | Identity/tenant checks in local tool calls | Inter-agent protocol authentication, mTLS and replay controls |
| ASI08 Cascading Failures | Per-process rate limits and circuit breaker | Distributed resource quotas, handler deadlines and fault injection |
| ASI09 Human-Agent Trust Exploitation | Separate approver, trusted action summary and digest | Human UX usability and coercion testing |
| ASI10 Rogue Agents | Local operator kill switch and redacted audit | Behavioral detection, distributed revocation and immutable telemetry |

Mappings are partial control relationships, not compliance certification. Rules retain selected OWASP LLM 2025 mappings for traceability; 2026 remapping is documented separately: prompt injection -> LLM01; excessive agency -> LLM03; supply chain -> LLM04; improper output handling -> LLM10. See https://genai.owasp.org/top-10-for-agentic-applications-2026/ and https://genai.owasp.org/top-10-for-llm-applications-2026/.

## Residual risk priorities

High: unprotected main and workflow/policy authority; absence of production runtime isolation; no live provider validation; incomplete static analysis; no independent adversarial assessment. Medium: bounded in-memory audit/state; framework-shaped corpus correlation; line-based SARIF fingerprints; package build dependencies pinned by version but not hashed; API development server only. Accept or mitigate with a named owner and evidence before production use.
