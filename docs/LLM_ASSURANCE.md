# OWASP LLM 2026 — control assurance

All ten categories have reference controls and explicit residual risks. This is not full prevention, independent audit or compliance certification.

| Risk | Reference control | Remaining gap |
|---|---|---|
| LLM01 Prompt Injection | Static taint, fixed role separation, authorization outside model | Live adversarial evaluations; injection cannot be fully prevented |
| LLM02 Sensitive Information Disclosure | Output secret-pattern/field rejection, report redaction, scoped identity | DLP/classification, encoded/novel secrets and real provider output |
| LLM03 Excessive Agency | Deny-by-default tools, scopes, tenant ownership, one-use approvals | External non-bypassable mediation |
| LLM04 Supply Chain | Pinned Actions, registry, wheel, SHA, trusted policy | Verified MCP package and model provenance, main attestation |
| LLM05 Data and Model Poisoning | Trusted digest allowlist for local evidence, immutable records | Model/training dataset provenance, semantic poisoning detection |
| LLM06 Unbounded Consumption | JSON depth/nodes/bytes, AST limits, per-agent requests and rate, tenant breaker | Distributed quotas, token/cost controls, handler deadline |
| LLM07 Misinformation | Exact source quotation and digest verification; abstain on missing evidence | Semantic entailment, model accuracy and human review |
| LLM08 Hidden Context Exposure | No secret system context in example; output field rejection | Indirect inference, arbitrary hidden context and live model testing |
| LLM09 Vector and Embedding Weaknesses | Tenant-scoped verified evidence retrieval, static RAG checks | Real vector DB ACLs, embedding poisoning, retrieval tests |
| LLM10 Improper Output Handling | Strict bounded JSON, output schema callbacks, taint execution sink rules | All production sinks and external tools must enforce schemas |

The evidence store is provisioned by trusted code, not model input. Hashes prove equality to trusted bytes, not truth or benign content. Output detection is heuristic and does not replace data classification. The gateway remains in-process with trusted registered handlers. Never put secrets in prompts. No live model calls are included.

Sources: https://genai.owasp.org/top-10-for-llm-applications-2026/ and https://genai.owasp.org/top-10-for-agentic-applications-2026/.

Second security review: validator and approval-preview callbacks cannot modify the authorized arguments; strict output schemas are required in the lab, optional for legacy generic gateways; unauthenticated and rate-limited denials are aggregated to preserve recent authenticated events. Local model/package artifact bytes can be checked against a trusted SHA-256 with a bounded read. This is not signed provenance, a secure file-descriptor handoff or proof of artifact safety. Production requires immutable artifacts, external audit retention, authorization before side effects, and isolated, time-bounded handlers. Output checks occur after the tool handler and cannot roll back effects.
