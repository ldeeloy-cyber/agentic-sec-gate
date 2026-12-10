# Agentic Sec Gate | AI Security & Agent Governance

**v3.0.0rc4 — validated reference implementation, not production certification**

Secure AI agents. Govern non-human identities. Enforce explicit authorization.

Agentic Sec Gate brings DevSecOps, IAM/PAM and agent security together through deterministic static analysis, identity governance and a local runtime authorization reference implementation. The core requires no LLM API, cloud account or real credentials.

## Architecture

```mermaid
flowchart TD
    A[Source code and PR] --> B[AI-SAST / trusted blob scanner]
    B --> C[SARIF / AI-BOM / security gate]
    D[Agent inventory and trusted MCP registry] --> E[NHI governance]
    E --> F[Risk report / CycloneDX inventory]
    C --> G[Security Command Center]
    F --> G
    H[Synthetic agent] --> I[Runtime Guard]
    I --> J{Policy decision}
    J -->|Allow| K[Trusted local tool]
    J -->|Review| L[Separate approver]
    J -->|Deny| M[Audit event]
    L --> I
    K --> M
```

## Quick start (Python 3.10–3.13)

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m benchmarks.smoke
python -m benchmarks.framework_matrix
python security_lab.py
python runtime_lab.py
```

### DevSecOps demonstration

```bash
python scanner.py --path examples --include-ignored --mode audit --sarif ai-sec-results.sarif --ai-bom ai-bom.json
python scanner.py --path examples --include-ignored --mode enforce
```

The second command intentionally exits 1 on the vulnerable fixtures. Exit codes: 0 = completed, 1 = blocked, 2 = incomplete/error. An audit does not block on findings; incomplete scans still fail.

### Governance and Command Center

```bash
python governance_cli.py --inventory labs/inventory.json --registry labs/registry.json --bom governance-bom.json > governance-report.json
python dashboard.py --sarif ai-sec-results.sarif --governance governance-report.json --output dashboard.html
```

Open dashboard.html locally. The displayed counts come from actual supplied reports. Download the report bundle and installable wheel from a successful GitHub Actions run.

## Modules

| Module | Evidence / scope |
| --- | --- |
| AI-SAST | Seven rules, Python AST and bounded taint, structured MCP/RAG configuration, basic text heuristics |
| Framework matrix | Six framework-shaped static fixture patterns; no installed SDK execution |
| NHI Guardian | Manifest-based identity ownership, expiry, privilege/scope validation, risk scoring and graph |
| MCP Trust Registry | Declared tool version, digest, origin, description and permission drift |
| Provider adapters | Read-only Vault entity and Conjur host metadata clients with mocked contracts; no live verification |
| AI-BOM | Heuristic scanner inventory and CycloneDX 1.6 component/dependency subset |
| Security lab and remediation | Synthetic static tests and review-only boolean assignment patches |
| Security Command Center | HTML from real reports, local read-only API, in-memory tenant and role separation |
| Runtime Guard | In-process authorization, expiring single-use approvals, rate limits, breaker, kill switch, redacted audit |
| Trusted Git scan | Base-policy scan of Git blobs; exact content-bound expiring exceptions; independent workflow protection still required |

## Validation

Run the full test suite and both corpora on the exact commit under review. CI tests Python 3.10–3.13, builds and installs a wheel, measures branch coverage and publishes report artifacts. Generated framework fixtures are correlated and are not a benchmark of general detection accuracy. See [validation and residual risks](docs/VALIDATION.md).

## Documentation

- [Architecture, threat model and OWASP mapping](docs/THREAT_MODEL.md)
- [Governance and provider adapters](docs/GOVERNANCE.md)
- [Security automation](docs/AUTOMATION.md)
- [Command Center](docs/DASHBOARD.md)
- [Runtime Guard](docs/RUNTIME.md)
- [Administration and release gates](docs/ADMINISTRATION.md)
- [Roadmap and acceptance status](docs/ROADMAP.md)
- [Interview demo and reproducibility](docs/DEMO.md)

## Important boundaries

No live LLM, real banking transaction, vault connection, production identity federation or distributed isolation is proven. The original gateway is in-process; RC3 adds a separate Linux service with kernel peer identity. See deployment prerequisites and residual risks before corporate adoption. GitHub ruleset settings must be applied and verified by an authorized administrator. No claim of OWASP certification, complete protection or production readiness is made. Licensed under Apache-2.0; see LICENSE.

Author: **Leandro Donizete Eloy** — Information Security Architect | AI Security | IAM & PAM | DevSecOps — [LinkedIn](https://www.linkedin.com/in/leandro-eloy-security).

## LLM security assurance

[OWASP LLM 2026 control matrix](docs/LLM_ASSURANCE.md): all ten categories mapped to reference controls and remaining gaps. Added bounded JSON, output policies, secret-field rejection, immutable tenant evidence, source quote checking, artifact hash verification and resilience regressions. Synthetic tests are not full protection or certification.

## Enterprise runtime boundary (RC3)

A dedicated Linux Unix-domain socket service maps kernel peer UIDs to an administrator-owned policy, exposes only synthetic allowlisted tools, and persists intent/result records and the operator stop latch. Systemd sandbox examples and setup instructions: [enterprise deployment](docs/ENTERPRISE_RUNTIME.md). No external tool credentials, cloud network, or real financial transactions are involved. Apache-2.0.

## Community acceptance (RC4)

See [Community lab](docs/COMMUNITY_INTEGRATIONS.md): live disposable OpenBao with TLS, OPA policy evaluation and CycloneDX 1.6 schema validation. CI package gate requires the community job. No real secrets or production endpoints are needed. Validation status must be checked on the exact CI run.
