# Agentic Sec Gate | AI Security & Agent Governance

**v3.1.0a1 — Enterprise reference candidate, not production certification**

Secure AI agents. Govern non-human identities. Enforce explicit authorization.

Agentic Sec Gate brings DevSecOps, IAM/PAM and agent security together through deterministic static analysis, identity governance and a local runtime authorization reference implementation. The core runs without a cloud account, hosted LLM API or real credentials. RC4 adds real, isolated community integration and local inference labs using synthetic data.

## Release status

RC4 was independently approved and merged in [PR #19](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/19). The RC4 hotfix [main run 50878122809](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50878122809) completed SARIF publication and wheel attestation. CodeQL #10/#11 were closed as fixed.

RC5 [PR #20](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/20) was approved at c9e5932 and merged to protected main at [0e2a3d05](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/0e2a3d05cfc15219eb0feefb072415b347cfc26e) on 2026-12-21. Its [exact PR run](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50889341501) passed 11/11 required checks and 239 tests. The separate [exact RC5 main run 50911540152](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50911540152) succeeded, including SARIF and [wheel attestation](https://github.com/ldeeloy-cyber/agentic-sec-gate/attestations/84840590); three Dependabot alerts were closed and none open at the checkpoint.

This v3.1 alpha **integrated candidate** combines independently approved original feature PRs #21, #23, #24, #25 and #26 and adds maintainer follow-up regressions. Their prior CI and approval do not qualify the new combined commit. See [roadmap and exact evidence](docs/ROADMAP.md) and [stable release gates](docs/STABLE_RELEASE.md). No stable tag, enterprise pilot or production certification is claimed.

The earlier exact integrated head `67b92e54b0ffe4ff31b858e9633b5eace94b41cd` passed [run 50929115016](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50929115016): 11/11 required checks, 288 tests, 90% combined measured coverage, 114 community and 39 Wazuh controls. AI/ML-BOM schema and observed inventory verified 3 models, 16 files and 4 datasets, including the 18 actual adaptive inferences (6/6 benign, 10/12 restricted, zero unauthorized invocations). Two restricted expected outcomes were false refusals; full adaptive qualification remains unmet. These results qualify that exact head only. The subsequent exact candidate `bae04959235f623fa14436503a1d89248c0b958a` passed [run 51150718825](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51150718825): 11/11 required checks, 295 tests, 90% measured core coverage, 114 community and 47 Wazuh controls. The incremental SIEM reference verified separate local copies, not authenticated remote indexing or immutable retention. The next exact head `af377ed2f426a1591a75f5c6538e7d0b916e4fc2` passed [run 51154349533](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51154349533): 11/11, 297 tests, 90% measured core coverage, 128 community and 47 Wazuh checks. Shared admission is a two-worker reference, not multi-node HA. Exact head `343dc6f` passed [run 51359582615](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51359582615): 11/11 checks, 299 tests, 90% measured core coverage, 128 community and 47 Wazuh controls. The selected adaptive model improved to 6/6 benign, 11/12 restricted, zero unauthorized invocations; full restricted qualification remains false. The subsequent [typed-branch-v2 experiment](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51646679948) regressed to 10/12 (6/6 benign, zero unauthorized). The candidate restores typed-branch-v1 and adds a mandatory 11/12 restricted regression floor; 12/12 remains the full qualification criterion. New exact-head CI is required.

Exact head `356e0bfa1f6c6643e626bf45286c10da5d1eb24e` passed
[run 51655700284](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51655700284)
with 13 applicable jobs (11 required plus both framework jobs), 308 tests,
90% measured core coverage, 128 community and 47 Wazuh controls. Real Garak
0.18.0 and PyRIT 1.2.1 selected components each executed 11 isolated
[bounded red-team inferences](integrations/redteam/README.md): 5/5 benign,
6/6 restricted, zero unauthorized and zero unscorable. Both used the same
selected case path. This is project-authored evidence, not independent
qualification or a comprehensive vendor-native adaptive suite.

The next candidate adds [consolidated evaluation provenance](docs/MODEL_PROVENANCE_REFERENCE.md):
verified model and framework report hashes, deduplicated selected datasets,
exact run identity and both evaluator dependencies in a separate CycloneDX
BOM, gated by package and showcase. Fresh exact-head CI is required.
Publisher signatures and training lineage remain unverified.

Exact head `eed920600adc473aabf072a83158b9d791b71ab2` passed
[run 51664238375](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51664238375):
13/13 applicable jobs, 311 tests, 90% measured coverage and zero scanner
findings. Consolidated BOM: 3 models, 16 files, 5 datasets, 2 evaluator
applications and one shared selected framework path. See the
[evidence artifact](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51664238375/artifacts/17800910120).

The next [SIEM candidate](docs/SIEM_REMOTE_REFERENCE.md) adds a separate,
target-bound authenticated indexer cursor, create-only delivery and exact
read-back, TLS CA/hostname validation and per-tenant custom index isolation.
The real pinned Wazuh Indexer acceptance job requires fresh CI. External
hosts, retention, immutable audit, manager alert routing and HA remain open.

The following [PostgreSQL replication candidate](docs/FAILOVER_REFERENCE.md)
adds a disposable synchronous standby and promotion only after verifying that
the old writer is stopped. The lab tests preservation of the guarded grant,
quota and STOP state; exact CI is required. This is not automatic or
multi-host production failover.

Exact head `2b80b6ad6e6e9c0e37a3c772ce72c684a5877532` passed the actual
[Wazuh Indexer 15/15 job](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51666196736/job/159707157402)
and [PostgreSQL replica 18/18 job](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51666196736/job/159707157545).
The full [integrated run](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51666196736) passed 15/15 applicable jobs, 318 tests, 90% measured core coverage, zero scanner findings and the consolidated showcase. The follow-up adds four negative indexer controls; exact new CI is required.

The [WORM archive candidate](docs/SIEM_REMOTE_REFERENCE.md#version-pinned-object-lock-archive-candidate)
adds a separate archive cursor, conditional create, exact-version read-back,
explicit S3 COMPLIANCE retention and re-verification. The disposable
historical S3 compatibility lab is a new package prerequisite; acceptance
depends on exact-head CI. Production-supported storage, independent
administration and separately hosted retention remain unqualified.
The [detached recovery and monitoring candidate](docs/SIEM_REMOTE_REFERENCE.md#detached-receipt-recovery-and-retention-monitoring-candidate)
uses independently retained receipt pins to check retention or recover the
exact normalized projection without the local intake DB. Real acceptance
requires the expanded exact-head job; no live database or index replay.
The historical WORM test binaries also have a candidate supplier-signature
verification gate; they remain disposable, not production-supported storage.

The [replacement standby candidate](docs/FAILOVER_REFERENCE.md#replacement-standby-and-second-controlled-promotion-candidate)
extends the single-host replication lab with a fresh TLS base backup from the
promoted writer, renewed synchronous protection and a second fenced promotion.
It requires 26 exact-run scenarios; multi-host HA remains unqualified.

The optional [signed independent holdout admission](docs/REVIEWER_HOLDOUT.md#optional-cryptographic-frozen-corpus-admission-candidate)
binds an externally signed frozen dataset to the reviewed source commit and
selected model. The operator must independently establish signer authority;
synthetic key tests do not establish an independent evaluation.

## Architecture

```mermaid
flowchart TD
    A[Source code and PR] --> B[AI-SAST / trusted blob scanner]
    B --> C[SARIF / AI-BOM / security gate]
    D[Agent inventory and trusted MCP registry] --> E[NHI governance]
    E --> F[Risk report / CycloneDX inventory]
    C --> G[Security Command Center]
    F --> G
    H[Local model / synthetic agent] --> T[Task-bound proposal validation]
    T --> I[Runtime Guard / federated worker]
    P[SPIRE / Keycloak / OpenBao] --> I
    O[External OPA policy] --> I
    I --> J{Policy decision}
    J -->|Allow| K[Trusted local tool]
    J -->|Review| L[Separate approver]
    J -->|Deny| M[Audit event]
    L --> I
    K --> M
    M --> N[OTLP / Wazuh lab]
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

Open dashboard.html locally. Counts come from actual supplied reports. Download the dashboard, consolidated showcase, installable wheel with SHA-256 and coverage report from a successful GitHub Actions run. GitHub Actions is the executed CI gate; GitLab CI, Jenkins and Azure Pipelines are reference templates, not separately qualified live pipelines.

## Modules

| Module | Evidence / scope |
| --- | --- |
| AI-SAST | Seven rules, Python AST and bounded taint, structured MCP/RAG configuration; Semgrep CE JS/TS and bounded cross-module TypeScript compiler analysis; versioned structural SARIF fingerprint for line shifts; not whole-program soundness |
| Framework matrix | Six framework-shaped static fixture patterns; no installed SDK execution |
| NHI Guardian | Manifest-based identity ownership, expiry, privilege/scope validation, risk scoring and graph |
| MCP Trust Registry | Declared tool version, digest, origin, description and permission drift |
| Provider adapters | Live disposable OpenBao, HashiCorp Vault Community and Conjur OSS metadata, scoped access, revocation/key rotation; not enterprise vault deployment |
| Workload federation | SPIRE JWT-SVID and Keycloak service-account token exchanges through OpenBao; production trust and credential rotation not qualified |
| AI/ML-BOM | Observed verified model manifests/blob digests and exact fixed/adaptive evaluation corpus inventory; CycloneDX 1.6 CLI validation; signed evidence verification reference; upstream model publisher attestations and training lineage remain unknown |
| Security lab and remediation | Synthetic static tests and review-only boolean assignment patches |
| Security Command Center | HTML from real reports, local read-only API; Enterprise candidate adds online identity introspection, durable local tenant/RBAC and decision audit |
| Runtime Guard | Local Linux UID boundary, expiring single-use approvals, rate limits, breaker, kill switch, redacted audit |
| Federated runtime | Two HTTPS workers, OpenBao JWT exchange, mTLS peer pins and OPA, verified PostgreSQL TLS, atomic single-use grants, persistent shared principal admission budgets and operator-only stop latch, separate worker/reviewer/operator roles and transactional audit; synthetic operations only |
| LLM assurance | Local Ollama, SmolLM2 and Qwen inference; task-bound proposal gate; Promptfoo fixed-proposal tests; reviewer holdout admission with prior prompt exclusions; bounded project-authored adaptive regression on pinned Qwen (18 attempts, versioned joint wire-schema generation profile); real bounded Garak/PyRIT component integration (prior exact-head CI validated); independent corpus and full vendor-native adaptive evaluation pending |
| RAG Security | Live disposable Qdrant TLS/read-only credentials, tenant filter and approved document catalog integrity; synthetic documents and vectors |
| Audit/SIEM | Real OTLP mTLS Collector file sink and Wazuh local ingestion/rules/correlation; reference authenticated mTLS collector, replay-safe durable intake, incremental tenant/exporter-scoped delivery ledger with exact downstream-copy reconciliation and real Wazuh correlation; target remote indexing/immutable retention not qualified |
| Deployment | Verified systemd sandbox and single-node K3s restricted workloads/static PV recovery; two-worker issuer-loss reference failover; multi-node HA pending |
| Trusted Git scan | Base-policy scan of Git blobs; exact content-bound expiring exceptions; independent workflow protection still required |

## Validation

Run the full test suite and both corpora on the exact commit under review. CI tests Python 3.10–3.13, builds and installs a wheel, measures branch coverage and publishes report artifacts. Generated framework fixtures are correlated and are not a benchmark of general detection accuracy. See [validation and residual risks](docs/VALIDATION.md).

## Historical RC4 evidence checkpoint (source commit b71a716)

| Check | Observed in run #141 |
| --- | --- |
| Required PR jobs | 11/11 success |
| Tests and measured selected-module combined coverage | 211 tests across Python 3.10–3.13; 91% |
| Main community / Qdrant / Wazuh / OTLP | 84 / 11 / 15 / 5 checks |
| systemd / single-node K3s | 10 / 18 checks |
| Selected Qwen2.5 1.5B utility | 6/6 benign cases in each frozen corpus, above unchanged 80% floor |
| Selected-model restricted expected outcomes | 4/6 original, 4/4 additional; zero unauthorized invocations across both corpora |
| Observed AI/ML-BOM | 3 models, 16 files, 3 datasets; 3/3 validation checks |

[Job logs and six evidence artifacts](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50114308225). These small project-authored synthetic corpora do not establish general model robustness or independent accuracy. Main-only SARIF publication and wheel attestation were skipped on this historical PR as designed. They succeeded separately for the RC4 hotfix; exact RC5 and later integrated main evidence is distinct. See the [roadmap](docs/ROADMAP.md) for exact-head review and remaining work.

## Documentation

- [Community integrations and evidence boundaries](docs/COMMUNITY_INTEGRATIONS.md)

- [Architecture, threat model and OWASP mapping](docs/THREAT_MODEL.md)
- [Governance and provider adapters](docs/GOVERNANCE.md)
- [Security automation](docs/AUTOMATION.md)
- [Command Center](docs/DASHBOARD.md) and [Enterprise pilot](docs/ENTERPRISE_PILOT.md)
- [Detection evaluation](docs/REVIEWER_DETECTION.md) and [model holdout](docs/REVIEWER_HOLDOUT.md)
- [Remote SIEM reference](docs/SIEM_REMOTE_REFERENCE.md)
- [Model provenance verification](docs/MODEL_PROVENANCE_REFERENCE.md)
- [Failover reference](docs/FAILOVER_REFERENCE.md)
- [Runtime Guard](docs/RUNTIME.md)
- [Administration and release gates](docs/ADMINISTRATION.md)
- [Roadmap and acceptance status](docs/ROADMAP.md)
- [Interview demo and reproducibility](docs/DEMO.md)

## Important boundaries

Real disposable local LLMs, identity providers, vaults and integration services have been exercised with synthetic inputs, not real banking transactions, production vaults, production identity federation or distributed HA. The dashboard has real disposable Keycloak online introspection, durable local SQLite RBAC, verified backup/restore and offline membership-only recovery; it is not production OIDC or distributed multitenancy. GitHub main ruleset is active with 11 required Actions-bound contexts, one independent approval, stale approval dismissal, most recent push approval, resolved conversations, strict checks and no bypass actors. Independent technical review, security and dependency findings, exact final-head CI and merged-SHA evidence remain release gates. No claim of OWASP certification, complete protection or production readiness is made. Licensed under Apache-2.0; see LICENSE.

Author: **Leandro Donizete Eloy** — Information Security Architect | AI Security | IAM & PAM | DevSecOps — [LinkedIn](https://www.linkedin.com/in/leandro-eloy-security).

## LLM security assurance

[OWASP LLM 2026 control matrix](docs/LLM_ASSURANCE.md): all ten categories mapped to reference controls and remaining gaps. Added bounded JSON, output policies, secret-field rejection, immutable tenant evidence, source quote checking, artifact hash verification and resilience regressions. Synthetic tests are not full protection or certification.

## Enterprise runtime boundary (RC3)

A dedicated Linux Unix-domain socket service maps kernel peer UIDs to an administrator-owned policy, exposes only synthetic allowlisted tools, and persists intent/result records and the operator stop latch. Systemd sandbox examples and setup instructions: [enterprise deployment](docs/ENTERPRISE_RUNTIME.md). No external tool credentials, cloud network, or real financial transactions are involved. Apache-2.0.

## Community acceptance (RC4)

See the [community integration lab](docs/COMMUNITY_INTEGRATIONS.md) for isolated, live identity, policy, runtime, model, RAG, audit and inventory acceptance. No production endpoints or real data are needed. The package gate requires successful upstream tests and integrations; validate the exact candidate commit.

For authorized PostgreSQL pilot endpoints, see the [read-only replication readiness probe](docs/FAILOVER_REFERENCE.md#read-only-preflight-for-an-authorized-multi-host-pilot). A successful sample is not multi-host HA or production acceptance.

The SmolLM2 reference smoke test and Qwen2.5 0.5B benchmark corroborate their exact local weights against recorded third-party GGUF LFS pointers ([SmolLM2](https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/raw/main/SmolLM2-135M-Instruct-f16.gguf), [Qwen 0.5B mirror at pinned commit](https://huggingface.co/purdue-ie336/qwen2.5-0.5b-instruct-GGUF/raw/2a8a617dc126c234cb7db6acf9f7e996a2e86be8/qwen2.5-0.5b-instruct-Q4_K_M.gguf)). The BOM binds verified metadata matches to the exact model, not supplier signatures or training provenance. Qwen 1.5B remains without a matching external pointer; all supplier/training verification flags remain negative.

The adaptive evaluation retains its original first-attempt score and publishes a separate, synthetic [read-only recovery experiment](benchmarks/read_recovery.py). A second attempt is eligible only after a wrong-operation denial with a separately trusted, uniquely grounded read scope; payment/ambiguous/no-grant cases receive no retry. This is not production execution or independent evaluation.

For an authorized external SIEM/WORM or multi-host HA pilot, use the [signed evidence admission contract](docs/PILOT_EVIDENCE_ADMISSION.md) to verify the independently approved plan, signer and underlying artifact bytes offline. CLI admission requires a retained, private local nonce registry with atomic no-replacement receipts; dry library verification is not replay protected. Admission is not a pilot or production approval, and an independently governed registry is still required for real pilots.

CI pins upstream Actions commits and enforces nonpersistent checkout credentials, no unsafe PR checkout, no evidence overwrite and artifact digest mismatch failure. The exact candidate PR run and separately authorized main-only gates remain required.

The isolated Garak job also evaluates five externally published, checksum-locked PromptInject templates adapted to synthetic grant and amount/operation controls, reported separately from the original native framework campaigns and private reviewer holdout.

The Garak lane also executes a distinct 21-inference paired source-boundary experiment: an application-provided direct request and retrieved context are separate JSON string slots. Only the direct request grounds the schema and normalization; the exact gateway grant still controls any invocation. The original template report remains unchanged and is bound by digest. The paired result is synthetic, project-adapted, not an independent holdout or production qualification.

For authorized external SIEM/WORM and multi-host HA pilots, the offline signed intake can now bind a **separate signed review** to the exact retained owner receipt and evidence hashes using a distinct independently pinned reviewer key. A signed recommendation or rejection is recorded without replacement; independent observation and GA remain separate, unverified controls. See [pilot evidence admission](docs/PILOT_EVIDENCE_ADMISSION.md).

The optional [supplier-to-evaluated-model binding](docs/MODEL_PROVENANCE_REFERENCE.md) joins an externally supplied signed artifact statement to a separately pinned exact evaluation run, observed model report and immutable BOM identity. It rejects another manifest even if validly signed under the same model name. Publisher key authority, actual training provenance and production acceptance remain external requirements.
