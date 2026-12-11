# Interview demonstration (English)

## 1 — Shift-left AI security
Run the vulnerable fixture audit and enforce commands from README. Show the SARIF result, rule IDs and nonzero blocking exit. Explain why audit must differ from incomplete analysis. Show the actual CI logs and artifact bundle.

## 2 — Non-human identity and MCP governance
Run governance_cli on the supplied inventory and registry. Explain least privilege, declared digest drift and the difference between metadata and effective permissions. Change a copy of the registry or manifest in a temporary directory and compare the risk outcome. Do not expose real employer data.

## 3 — Banking and RAG runtime
Run python runtime_lab.py. It demonstrates a permitted synthetic balance query, denied cross-tenant retrieval, denied over-limit action, separate approval, single-use authorization and the operator kill switch. Explain the trust boundary and what must change for a real external gateway.

## 4 — Security Command Center
Build dashboard.html from the actual reports. Explain what each count measures and why a zero finding count is not proof of safety.

## Elevator pitch
I designed and built a reference platform that combines AI-specific static analysis, non-human identity governance, MCP trust controls and a deterministic authorization layer for agent tool calls. I integrated regression tests and security gates into CI/CD, and used synthetic banking and retrieval scenarios to demonstrate least privilege, approval and tenant isolation. The prototype provides reproducible evidence and documents the remaining production trust boundaries.

## Evidence discipline
Use the latest successful CI run and exact commit when citing metrics. Describe generated fixtures as regression tests, not independent real-world accuracy. Do not claim production deployment, full OWASP compliance, real vault integrations, or business impact until verified.

## Consolidated showcase

From repository root, run `python integrations/community/showcase.py --output showcase.html`. This executes the actual scanner twice on isolated copies of fixed fixtures (enforce mode: expected exit 1 vulnerable, 0 secure), governance and the nine runtime scenarios, then generates offline HTML. CI downloads the current run's evidence and coverage artifacts and adds a consolidated snapshot; see `agentic-sec-gate-reports/showcase.html` and `showcase-report.json`. No model, credential or network dependency for the local core demo. The CI snapshot is not live telemetry; it does not certify production. The in-memory runtime does not establish an OS boundary; that is covered by the separate Linux UID integration job. Source label is informational, not a cryptographic attestation of the report. Use a fresh output filename for each execution.
