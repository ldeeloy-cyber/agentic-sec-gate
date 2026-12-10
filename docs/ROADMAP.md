# Engineering roadmap and release gates

Each milestone requires test evidence, security review, documentation and a clean CI run. Do not mark a phase complete on code presence alone.

| Phase | Scope | Acceptance criteria |
| --- | --- | --- |
| 2.1 | Hardening | Explicit PR refs, strict policy, audit/enforce/error semantics, regression tests, no duplicate workflow; clean CI; licensing and trusted policy review |
| 2.2 | Detection | Scope-aware dataflow, structured MCP/RAG parsers, SARIF fingerprints, labeled positive/negative corpus; measured precision/recall |
| 2.3 | NHI/MCP | Identity inventory and permissions graph, Conjur/Vault read-only adapters, trust registry, CycloneDX export; synthetic integration tests |
| 2.4 | Red team/remediation | Local adversarial scenarios, deterministic validation, isolated patch proposals, no direct merge; test evidence |
| 2.5 | Command center | API, dashboard sourced from real scan reports, RBAC, audited metrics, sensitive-data redaction; integration tests |
| 3.0 | Runtime | Deny-by-default tool gateway, identity-bound policy, expiring approval, egress boundaries, kill switch and telemetry; adversarial and bypass tests |

Final acceptance: three review passes (functional/regression, security/threat model, architecture/operations); publish reproducible test results and explicitly record residual risks. No invented benchmark numbers. Keep core independent of model APIs. License selection remains with repository owner.
