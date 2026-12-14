# Engineering roadmap — v3.0.0rc2 status

| Phase | Implemented and tested in reference implementation | Still required for full scope |
| --- | --- | --- |
| 2.1 | Strict policy, explicit Git refs, audit/enforce/error, trusted blob scanner, content-bound exceptions, CI, wheel | Activate admin protection, select license, independent trusted workflow, main SARIF/attestation run |
| 2.2 | Bounded dataflow, seven rules, structured MCP/RAG, six framework-shaped patterns, 16 smoke + 384 generated regression fixtures | Independent corpus, JS/TS semantic analysis, full interprocedural and framework SDK integration, stable fingerprints across line edits |
| 2.3 | NHI inventory, graph, drift registry, risk scoring, minimal provider GET adapters, CycloneDX subset | Live authorized Conjur/Vault validation, effective permissions, rotation, full AI/ML-BOM schema validation |
| 2.4 | Synthetic security lab, review-only deterministic remediation, scheduled CI, pinned actions | Live controlled LLM red-team tool integrations, isolated automatic PR proposals, alert/ticket integrations |
| 2.5 | HTML report, local JSON API, role/tenant tests | Production OIDC, durable database, immutable audit, trends and multi-tenant deployment |
| 3.0 | Local reference gateway, approvals, rate/breaker/kill switch, synthetic banking/RAG | Non-bypassable network/process mediation, workload federation, egress controls, distributed state and external telemetry |

Final release gate: three review passes (functional, adversarial/security, architecture/operations), evidence on the exact head commit, independent review and administrative protection. This is a release candidate, not full production completion. No fabricated claims or metrics.

RC2 assurance adds reference controls mapped to all ten OWASP LLM 2026 categories (see LLM_ASSURANCE.md). This does not eliminate the remaining production tasks in the table.

## RC3 priority tracking

- Main protection: active, verified via GitHub; all six check source bindings verified; independent review still incomplete.
- Apache-2.0: owner authorized, license in candidate.
- Independent local runtime: implementation and real-UID integration validated locally against exact Git blobs (Python 3.13.5, 15 unit/integration tests and 10 real-UID scenario groups). Full CI matrix and target systemd sandbox verification remain gates.
- Trusted policy: existing base-blob gate and independently managed organization workflow template; require actual positive/negative CI and independently controlled workflow before claiming enforcement.
- Remaining full production scope: external backend adapters, workload federation, egress policy, distributed state and audit, independent live adversarial benchmark, JS/TS semantics and full AI/ML-BOM remain open. No production sign-off without evidence.

RC3 follow-up: run 48580553563 failed at startup with zero jobs. RC3 CI, package, coverage and sandbox acceptance remain open. Package gate now requires successful trusted base scan on PRs in addition to tests and runtime boundary. Main remains unchanged.

## RC4 community acceptance

RC3 merged at cd57dda; all eight required checks bound, main workflow 48668392833 succeeded including SARIF and package attestation. RC4 adds a real local OpenBao API acceptance with short-lived scoped credential and revocation; external OPA evaluation of combined governance and observed identity metadata; official CycloneDX CLI schema validation. These are separate lab integrations, not production runtime federation or full AI/ML inventory. Remaining: real Conjur contract, independent workflow authority/reviewer, systemd target acceptance, distributed enforcement and HA, external audit/SIEM, real LLM adversarial evaluation, JS/TS semantics and model/dataset provenance. See COMMUNITY_INTEGRATIONS.md.

RC4 also adds a bounded stopped-journal exporter via OTLP HTTPS/mTLS and a real OpenTelemetry Collector acceptance with local file sink. Production SIEM retention/correlation, immutable storage, and resilient delivery remain open.

RC4 federation extension: SPIRE JWT-SVID and Keycloak service-account tokens exchanged through real OpenBao JWT auth roles, with bound subject/issuer/audience/authorized party and short-lived scoped tokens. Validation pending exact CI. Conjur OSS and HashiCorp Vault Community, model red-team and production integrations remain open.

RC4 extended community lab: SPIRE/Keycloak federation (15 actual cases passed in 48782073867), HashiCorp Vault Community metadata compatibility (48782423104), Conjur OSS scoped metadata/key rotation and local Ollama model policy invariants added; exact current CI evidence needed for latter two. Production identity rotation and trust refresh, independent LLM red-team frameworks and larger corpus remain open.

2026-12-11: 11 required checks verified bound to Actions; PR #19 remains draft. Added consolidated showcase with real scanner enforce exits, governance and synthetic runtime and current-run integration evidence. Added runtime-client CLI tests to address coverage omission. Remaining independent model benchmark and production gates unchanged.

2026-12-13: added RAG adapter and Qdrant lab with mandatory tenant filter, independently approved document catalog, TLS and read-only backend credentials, runtime scope and output checks. Added candidate-model manifest discovery only; stronger-model execution and independent benchmark remain open until validated. The CI package retains all existing gates.

2026-12-13: Qdrant 11/11 real lab scenarios passed; task-bound Qwen2.5 12 actual inferences, zero unauthorized invocations, 3/6 legitimate operations correct (50%, target 80% not met). PR #80 all applicable jobs passed, 155 tests, 91% combined coverage. Added Semgrep CE complementary JS/TS taint rules and isolated fixture lab; exact new CI evidence required. Full model utility, independent red team and production-grade semantics remain open.

## 2026-12-14 — release candidate acceptance matrix
Previous exact head aed18ce passed run #90: 168 tests, 89% measured coverage, 11 required checks, 60 community scenarios, including distributed SPIRE/Keycloak, mTLS, PostgreSQL claim concurrency and Promptfoo 12 fixed proposals. Current candidate adds verified DB TLS, separate reviewer service/role, non-superuser schema owner and transactional audit events. Acceptance requires successful exact-head CI with plaintext and wrong CA denial, review bypass and replay denial, positive synthetic review, one-use execution, audit sequence and mutation denial. No real payment, human MFA, immutable external audit or production availability asserted. Remaining release gates: independent reviewer/workflow authority and dependency review; main SARIF and provenance; model utility >=80% and independent adaptive evaluation (Garak/PyRIT); full cross-module JS/TS and independently labeled corpus; AI/ML-BOM model/data provenance; external SIEM and immutable retention; production service identities, network/egress boundaries, rotation, systemd/K3s/HA and recovery; dashboard OIDC and durable multi-tenant deployment. Scope of lab acceptance is not equivalent to production.
