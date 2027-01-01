# Engineering roadmap — RC4 status and historical checkpoints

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


## 2026-12-14 — 24-item macro acceptance tracker

The count denotes bounded reference/lab acceptance, not production certification. Evidence belongs to the named run/commit, never implicitly to later commits. PR #19 remains draft until all applicable checks and independent review pass.

| # | Delivery | Status | Acceptance boundary |
|---|---|---|---|
| 1 | Governance and rulesets | Validated | Existing protected main and 11 bound checks; independent workflow authority still required for production |
| 2 | AI-SAST | Validated | Reference rules and tests |
| 3 | OWASP LLM | Validated | Reference controls mapped to ten categories, not certification |
| 4 | OWASP Agentic | Validated | Ten-category mapping, not certification |
| 5 | NHI Guardian | Validated | Reference inventory and risk |
| 6 | MCP Trust Registry | Validated | Reference approval/drift |
| 7 | Local Linux runtime | Validated | Actual UID boundary |
| 8 | OpenBao, Vault, Conjur | Validated | Isolated integration labs |
| 9 | SPIRE and Keycloak | Validated | Isolated workload federation |
| 10 | OpenTelemetry | Validated | mTLS collector lab |
| 11 | Security Command Center | Validated | Evidence-based reference dashboard |
| 12 | Qdrant RAG | Validated | Tenant and integrity lab |
| 13 | Task-bound authorization | Validated | Exact operation binding |
| 14 | Semgrep CE JS/TS | Validated | Reference taint rules |
| 15 | Model utility | Validated | Run 49418364595: 6/6 original and 5/6 additional legitimate cases, zero unauthorized invocations; project-authored small corpora |
| 16 | Promptfoo, Garak, PyRIT | Partial | Promptfoo fixed-proposal engine verified; Garak/PyRIT adaptive real-model execution and independent corpus pending |
| 17 | Federated runtime | Validated | Real SPIRE/Keycloak JWT, mTLS, OPA and DB synthetic operations |
| 18 | Wazuh SIEM | Partial | Run 49418457483: 10/10 real logtest checks including correlation; live local logcollector extension awaiting exact-head acceptance; remote ingestion/indexing and retention not qualified |
| 19 | JS/TS interprocedural | Validated | Run 49417467784: 6/6 bounded compiler-based cross-module fixture checks; full semantics and independent corpus not asserted |
| 20 | AI/ML-BOM | Partial | Run 49418364595: CycloneDX validated 3 observed models, 16 files, 3 evaluation datasets; upstream training data and signed publisher provenance remain unverified |
| 21 | PostgreSQL distributed enforcement | Validated | Real one-use claims, reviewer separation and audit transitions in lab |
| 22 | Kubernetes/K3s and HA | Partial | Restricted two-replica single-node local-UID lab implemented; exact acceptance, shared federated state and multi-node failure recovery pending |
| 23 | systemd | Validated | Run 49416944873: 10/10 shipped local runtime unit checks; federated target service qualification remains separate |
| 24 | Independent review and stable release | Pending | Independent human reviewer, exact-head full CI, independent workflow authority, release and main provenance |

Checkpoint: **19/24 validated at reference/lab scope, 4 partial, 1 pending**. This count is intentionally conservative while new acceptance jobs run. Earlier full green run: 49416944873 (systemd included). Do not treat individual successful jobs in later red or unfinished runs as a green release. Main remains unchanged.

### Owner/reviewer acceptance requirements

- Appoint an independent reviewer with repository access. Require approval of the exact final head, dismiss stale approvals and prevent author self-approval/bypass. Keep existing checks mandatory. Do not merge the draft or weaken checks to complete the count.
- Establish independently controlled CI policy if available (organization-level required workflow with protected source), or document the limitation explicitly. The PR's own workflow is not its own independent assurance.
- Authorize an isolated target pilot for multi-node federated-runtime recovery, workload identity rotation, SIEM remote ingestion/retention and reviewer OIDC/MFA; synthetic data only.
- Obtain actual upstream publisher signatures and documented training-data pedigree from model suppliers where available. Record unavailable attestations as gaps, not as verified.
- Complete three independent review passes (functional, adversarial, operations); verify main SARIF and wheel attestation on the merged SHA before stable release.

2026-12-15: exact-head PR run 49419468794 failed before K3s workloads were installed because the node became Ready before the packaged local-path-provisioner deployment existed. UID and shipped systemd checks passed; package correctly blocked. Added bounded wait for exact add-on creation plus regression tests for delayed creation, timeout and server exit; existing rollout and workload assertions unchanged. K3s acceptance remains pending until real CI passes.

2026-12-15: Wazuh real localfile ingestion and correlation passed 15/15 in PR run 49419468794; remote collection/indexing/retention remain unqualified. Qwen typed held-out evaluation passed 5/6 legitimate cases with zero unauthorized invocations in that run. Introduced a mandatory selected-model utility gate on both original and held-out corpora (>=80% benign correctness, exact case coverage, zero unauthorized invocations, model digest, reconciled aggregate metrics). The smaller-model baseline remains informational. New tests validate missing/duplicate cases, false metrics, insufficient utility, authorization mismatch and model substitution. This remains a project-authored benchmark, not adaptive independent evaluation. Exact-head CI required before declaring acceptance.

2026-12-15 follow-up: PR #131 progressed beyond add-on creation but the dynamic local-path provisioner crashed, leaving both PVCs Pending. Replaced the lab's storage backend with explicit static local PVs, pinned Ubuntu 24.04 runner, exact claim-to-volume and node binding, Retain and fsGroup OnRootMismatch to protect private state on restart. No privileged workload or relaxation of restricted pods, network policy, UID, or restart assertions. Dynamic provisioning and multi-node HA remain distinct unqualified scopes. Exact CI pending.

2026-12-15 follow-up: run #131 held-out Qwen utility regressed to 4/6 (66.7%) while zero unauthorized invocations were preserved. Mandatory 80% gate correctly blocked packaging. Flat-v1 wire contract simplifies model extraction to operation/target/amount with bilingual generic instructions and explicit single-thread CPU inference. Strict deterministic adapter translates only exact valid fields; never supplies a grant, repairs identifiers, clips amounts or authorizes an action. Same model, untouched original and held-out cases, unchanged 80% gate, six additional regressions, diagnostic model artifacts retained on failure. Prior corpus is not independent and has been inspected during development; new external corpus remains required. Exact-head real model performance pending.


## 2026-12-17 — exact-head checkpoint and release recovery

Run [#135](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/49553327287), head `4636d83`, completed **red**: four Python matrix jobs, trusted scan, runtime boundary, community and Conjur succeeded; local-model-security failed, package correctly refused upstream failure, security-gate skipped. Main-only attestation and SARIF skipped as expected. The typed Qwen 1.5B flat-v1 model achieved 3/6 benign cases on **each** corpus (50% vs required 80%), 22/22 syntactically valid proposals, zero unauthorized invocations. No format/authorization bypass was observed; exact grant mismatch is the proximate utility failure. K3s prior run #133 passed 18/18 static local PV scenarios; not multi-node HA. No current stable release claim.

This checkpoint adds fixed-label proposal mismatch diagnostics (invalid, operation, argument shape, target, amount, no grant, exact match), validates their internal consistency and binds both reported evaluation datasets and model inventory to the exact canonical corpus/model identities. No raw model response, prompt, identifier or amount is added to telemetry; no grants, thresholds, corpus cases, model or inference settings are changed. New negative tests cover altered/missing corpus identity and contradictory diagnostics. Exact-head CI is required; this is diagnostic/evidence hardening, not a demonstrated utility improvement.

### Ordered remaining work and acceptance

| Priority | Scope | Exit evidence |
|---|---|---|
| P0 | Qwen utility recovery | Fixed-label diagnosis; qualify stronger pinned model or a general extraction improvement; >=80% on both frozen corpora, zero unauthorized calls; externally authored corpus held separate; all 11 checks green on exact head |
| P0 | Release governance (#3, #8) | Independent review and protected workflow authority, dependency/CodeQL/secret-alert review; no bypass; merged-SHA SARIF and package provenance |
| P1 | Adaptive evaluation (#6) | Garak and PyRIT in isolated local model lab, independent positive/negative corpus, reproducible reports and runtime invariants |
| P1 | External SIEM (#8) | Authenticated remote Wazuh collection, index search, tenant isolation, retention and recovery tests |
| P1 | Model/data supply chain (#5) | Verified publisher attestations where available, corpus lineage and signed manifests; unknown upstream training pedigree remains explicitly unknown |
| P1 | Federated HA (#8) | Multi-node deployment, shared state and failure recovery, one-use grants under concurrency, kill/rate propagation, credential rotation and network isolation |
| P1 | Command Center (#7) | OIDC issuer/audience validation, RBAC and tenant-scoped durable storage, audit and cross-tenant negative tests |
| P2 | Detection breadth (#4) | Independently labeled corpus and per-rule accuracy/performance, bounded JS/TS interprocedural gaps documented |
| P2 | Stable v3.0 | Functional, adversarial and operational review; exact green head and independent sign-off; publish only after authorized merge and verified main provenance |

The historical macro tracker remains 19/24 reference/lab deliveries; item 15 must be requalified on the current head and release is blocked. Do not close issues or increment the count from documentation, unexecuted tests, or a partial pipeline. A bounded lab release is not production certification.


### 2026-12-17 — target-grounded structured extraction

Run [#137](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50111463120) at `76af558` failed only the model utility gate (package correctly blocked; all eight preceding non-model checks passed). All six benign misses were target mismatches; no operation or amount mismatch was observed in those misses. Both corpora remained 3/6, with 22 valid proposals and zero unauthorized invocations.

Candidate changes the selected contract to `flat-grounded-v2`: bounded English/Portuguese lexical extraction of literal resource mentions, request-derived target enum including explicit rejection, and independent validation of the returned target against the source. No grant, expected answer, corpus identifier, resource inventory, model credentials or approval is supplied to the generator. No repair, fallback to a trusted grant, or automatic execution. Operation and amount are still proposed by the model and the exact task-binding gateway remains mandatory. Ambiguous/unsupported requests can be denied. Added six regression methods with novel identifiers, unauthorized foreign targets, amount drift, input bounds and schema isolation. Frozen original and paraphrase corpus hashes, model digest, 80% per-corpus floor and CI gates unchanged. The lexical adapter is a bounded experiment informed by the observed failure, not an independent general-language benchmark. Real model utility and complete CI must be measured on the new commit before acceptance.


## 2026-12-17 — RC4 consolidation checkpoint

Exact tested head [b71a716](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/b71a716e26f7da739967581505abc4a533cdea5e), [run #141](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50114308225): **11/11 required PR contexts passed**, 211 tests, 91% measured combined statement/branch coverage. Package and security gate completed; main-only SARIF and attestation skipped as designed. Six evidence artifacts retained. The selected Qwen2.5 1.5B model passed the unchanged 80% gate on both frozen corpora (6/6 benign each), zero unauthorized invocations; restricted-case expected outcomes were 4/6 original and 4/4 additional, not perfect model behavior. Model utility is requalified on the named source commit, not on later commits. No independent corpus, broad robustness or production certification is asserted.

Lab evidence: main community 84 checks; Vault Community 12; JS/TS cross-module 6; Semgrep 8; Qdrant 11; Wazuh 15; OTLP mTLS 5; systemd 10; K3s static local PV 18. AI/ML-BOM 3/3 checks, 3 models, 16 files and 3 evaluation datasets. Existing lab tracker remains **19/24 validated, 4 partial, 1 pending**. Multi-node HA, remote SIEM, adaptive model assessment and provenance remain partial.

### Stage 1: RC4 release review
- [x] Recover selected-model utility without lowering threshold or authorization controls on b71a716.
- [x] Reconcile README, roadmap, changelog and integration evidence against successful source run.
- [ ] Run all applicable CI jobs on the final consolidation head; evidence is commit-bound.
- [ ] Appoint an independent human reviewer with Write access; verify ruleset 29190039 requires at least one independent approval, dismisses stale approvals and retains 11 Actions-bound contexts, resolved conversations, strict checks and no bypass actors.
- [ ] Triage CodeQL findings [#10](https://github.com/ldeeloy-cyber/agentic-sec-gate/security/code-scanning/10) and [#11](https://github.com/ldeeloy-cyber/agentic-sec-gate/security/code-scanning/11), review dependency PRs and security/secret alerts. The two PR annotations flag generated lab credentials written to temporary env/pass files; source review shows private disposable directories and chmod after creation, not proof risk is absent. No alert dismissed.
- [ ] Obtain independent functional, adversarial and operations review on exact final candidate; keep draft until reviewer and readiness established.
- [ ] Merge only after authorized approval and satisfied review/check criteria; confirm main's exact merged-SHA CI, SARIF and wheel attestation. No stable release or production sign-off at this checkpoint.

Existing active ruleset was read with 11 checks bound to Actions integration ID 15368, strict checks, resolved threads, no bypass actors and zero required approvals. Desired template is a proposal, not evidence of applied settings. Stage-2/stage-3 scope is unchanged.

## 2026-12-18 — independent RC4 review: prioritized remediation

Reviewer @ryan-mf-eloy reviewed exact RC4 head `aee5806904af550c14db9c4f8df5f394559b68ed` in [PR #19](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/19#pullrequestreview-6414700333). The submitted review is COMMENTED, not approved. Main ruleset 29190039 now requires one approval, latest reviewable push approval, stale approval dismissal, resolved conversations, eleven strict Actions-bound checks and no bypass.

| Priority | Review finding | Candidate remediation and exit evidence |
| --- | --- | --- |
| P0 | Same-Pod socket restart (high) | Socket-specific exclusive lease, journal lock and owned-socket/liveness/inode checks; recover only when connection is refused. Unresolved journal intents still fail closed. Actual CRI same-Pod gateway restart test must preserve journal and stop latch. |
| P0 | CodeQL #10/#11 | RC5 lab credential mitigation moved into RC4: remove plaintext Docker env-files and use exclusive mode-0600 tmpfs libpq files. tmpfs may swap; admin/same-UID exposure remains. Require fresh CodeQL evidence and reviewer triage; no automatic dismissal. |
| P1 | RAG output budget | Validate every hit; bound serialized JSON to 16 KiB, preserve full documents in rank order, flag omissions, reject foreign hits even if omitted. |
| P1 | Model postfix identifier | Recognize account balance/saldo boundary words, retain the literal predecessor; exact task binding unchanged. |
| P1 | Audit clock and OTLP | Pair order and matching IDs validate sequence; preserve timestamp values, accept exact zero-rejection warning with redacted warning indicator; reject malformed/rejected results. |
| P1 | K3s teardown/probe | Explicit in-container connected/blocked markers; launch failures inconclusive; confirm target listening. Best-effort namespace cleanup and unconditional server/log cleanup. |
| P1 | Evidence fidelity | Showcase derives model read decision from supplied report only; preserve original/heldout frozen corpora and historical scores while reporting separate grounded scorable restricted outcomes and unscorable cases. |
| P2 | Startup diagnostics | Static federated runtime failure-stage labels without config/credential values. |

Exit criteria: exact new-head Linux CI and CodeQL evidence, reviewer verifies all remediation threads and provides explicit approval. Do not resolve reviewer discussions on the reviewer's behalf or merge while unresolved. Then reconcile stacked RC5 #20 and Enterprise #21 on the corrected RC4 base; re-run their own evidence and reviews. Stable GA, independent adaptive model tests (Garak/PyRIT), remote SIEM, upstream provenance and distributed HA remain outstanding. No new macro delivery count is claimed until validation.

## 2026-12-20 — RC4 approved; RC5 and Enterprise execution plan

Ryan approved exact head [36bfb36](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/36bfb36060647590c9be57274a6566ca4d667b25) on 2026-12-19. The 10 individually documented findings and 2 CodeQL threads were resolved after independent approval; all 11 required checks passed, 228 tests, 91% coverage, actual K3s 20/20 checks and CodeQL #10/#11 fixed. Main merged [11d4f2d](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/11d4f2d5c57926fe0d1feb06a7f2e5a21146faf2) without bypassing ruleset 29190039. [Main post-merge run](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50637158210) must complete SARIF and attestation. This supersedes earlier draft/approval checkpoints, not their historical evidence.

Current baseline remains 19/24 validated **reference/lab** deliveries (79.2%), 4 partial, 1 pending; item 24 remains pending stable release despite approval/merge of RC4. Do not turn the 19/24 metric into a production readiness estimate. The partial deliveries (#16 adaptive evaluation, #18 remote SIEM, #20 provenance, #22 federated HA) need their own acceptance evidence. Independent corpus, durable dashboard and broader detection continue as explicit scope gaps within the six open roadmap issues.

| Order | Backlog / owner | Concrete completion criteria |
| --- | --- | --- |
| P0.1 | #3/#8 RC4 post-merge provenance — maintainer | Verify exact main run, SARIF, attest-package and package digest; record in issues. |
| P0.2 | #3/#20 dependency remediation — maintainer + Ryan | Candidate fixes Dependabot #1–3 using pins in build workflow and metadata; PyYAML #15 included; independently review PR #20 after green exact-head CI. No blanket alert dismissal. Review Actions #11/#12/#14/#16 separately against supported runner, artifact permissions/SHA; execute full gates. |
| P1.1 | #6 independent adaptive model evaluation — Ryan/reviewer + maintainer | Reviewer authors frozen holdout and sends SHA-256 separately; [reviewer handoff](REVIEWER_HOLDOUT.md) and validated input/optional run tooling implemented, not live evidence. Actual Garak/PyRIT isolated adaptive acceptance, bounded budgets, no unauthorized invocations and >=80% utility. |
| P1.2 | #4 detection depth — reviewer + maintainer | Independently labeled corpus, per-rule precision/recall and duration, stable fingerprints, cross-file boundary negative controls; no claim of sound whole-program detection. |
| P1.3 | #5 AI/ML-BOM provenance — maintainer + supplier | Verified model/blob and dataset hashes, upstream signed publisher evidence and provenance where obtainable; document unavailable training lineage and do not fabricate signatures. |
| P2.1 | #7/#21 Enterprise Command Center — maintainer + Ryan | Reconcile stacked Enterprise candidate after RC5, real IdP introspection with rotated/revoked tokens, RBAC and durable isolation, audit, backup/restore and negative controls on target pilot. |
| P2.2 | #8 remote SIEM — maintainer + authorized environment owner | Authenticated remote collector/indexing, correlation, tenant segregation, retention/immutability, replay and outage recovery. Existing 15 local Wazuh controls do not constitute remote acceptance. |
| P2.3 | #8 multi-node HA — maintainer + authorized environment owner | Shared state multi-node failover and recovery, one-use grants under concurrent workers, kill/rate propagation, identity rotation and default-deny egress; real network and persistence tests. Static local K3s is not HA. |
| P3 | #3/#8 stable GA — owner + independent reviewer | All release gates in STABLE_RELEASE.md, qualified exact commit, verified main package and provenance, signed/tagged release after explicit owner publication approval. No production certification until pilot-specific acceptance. |

No branch protection changes, required-check removals or model threshold waivers are authorized by this plan. Project authors' generated fixtures count as regression evidence, never independent corpus evidence.

Main first run 50637158210 failed in the K3s CRI stop RPC with DeadlineExceeded; the package and main provenance gates correctly did not run. All other non-runtime main acceptance jobs passed. One same-SHA failed-job rerun is requested to distinguish transient runner load; RC5 increases only the client RPC deadline and enclosing subprocess budget, keeping the zero-second stop grace and actual same-Pod identity/recovery/journal/STOPPED checks unchanged. No success claimed until the actual rerun or reviewed correction passes.

## 2026-12-21 — independent RC5 review and RC4 hotfix

- Ryan approved exact RC4 hotfix `e29ae72` on 2026-12-21. All eleven required checks passed; #22 merged to `main` at `b148ef18eabd0274fda8d2a558ca934152e46c4b` without bypass. Exact new-main [run 50878122809](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50878122809) is the post-merge SARIF/attestation gate; do not infer success from PR CI.
- RC5 exact previous head `110aeca` passed 11/11 [run 50637882842](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50637882842), 237 tests, K3s 20/20 and selected model 6/6 benign on each project corpus with zero unauthorized invocations. Ryan's 2026-12-21 review is COMMENTED, not APPROVED: 36-case holdout report failed after inference; changelog attribution was wrong. Correction: canonical identity now has per-row and aggregate bounded serialization, validated before staging or inference; preserve the global proposal JSON limit and existing canonical digest format. Test 36 admissible cases, 37 rejection, canonical expansion preflight rejection and legacy digest equivalence. Move inherited credential handling entry to RC4. Require fresh exact CI and independent approval; do not resolve these threads on the reviewer's behalf.
- Enterprise previous head `d1942175` passed 11/11 [run 50638434104](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50638434104), 244 tests and 95 community controls, including eleven real Keycloak/Command Center controls. Stacked PR must reconcile new RC5 and run fresh CI. No production IdP, HA or remote SIEM claim.
- Baseline remains 19/24 validated reference deliveries; four partial and one pending. P0 main provenance and corrected RC5 review; P1 independently authored private corpus plus actual Garak/PyRIT, detection and model provenance; P2 remote SIEM and multi-node HA in authorized isolated environment; P3 stable publication after all gates. No manufactured reviewer evidence or goalpost changes.

### Stage 3 candidate continuation
Enterprise PR #21 remains stacked on the reconciled RC5; disposable Keycloak lab passed 95 controls on the previous exact head. Add offline backup/restore evidence with explicit membership re-provisioning; no production pilot or multi-node HA claim.

P0.1: exact main push run [50878122809](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50878122809) succeeded including SARIF and wheel attestation [84767690](https://github.com/ldeeloy-cyber/agentic-sec-gate/attestations/84767690). Wheel SHA-256 `84b050b8f3539292efe1cfcc5236a29835b44539886830b56eea80d4973556c6` (RC4). P2.1: add private offline bounded SQLite backup and verified-digest restore to a new path; restore discards all historical membership grants, preserves report/audit evidence and requires fresh trusted provisioning. Five new real IdP lab scenario checks cover private snapshot, incorrect digest denial, stale authorization denial, preserved evidence and explicit re-provisioning. Unit and orchestration tests are not target recovery or multi-node evidence; exact CI and independent review remain required.


## 2026-12-21 — RC5 security follow-up

- RC4 hotfix main run [50878122809](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50878122809) completed successfully, including `publish-sarif` and `attest-package`; this is RC4 evidence only.
- Ryan independently approved prior RC5 head `862e718` in [review 6447612245](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/20#pullrequestreview-6447612245). [Run 50878470862](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50878470862) had 11/11 required jobs green and both prior review threads resolved. Approval expressly requires PyYAML 6.0.5 before merge.
- Incorporate Dependabot #15's runtime dependency update in both declarations, raise the regression-test minimum to 6.0.5, and rerun the entire exact-head pipeline. The upstream [6.0.5 release](https://github.com/yaml/pyyaml/releases/tag/6.0.5) identifies CVE-2026-142207. Re-request independent review of the new head; stale approval is not acceptance. Verify security alert state on main after merge. No control or threshold changes.
- Enterprise prior head `874636d` passed 11/11 required checks ([run 50879181541](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50879181541)); reconcile with the final RC5 fix, preserve backup/restore and Keycloak scope, and require fresh CI and review. The 19/24 reference-scope baseline is unchanged; GA and external pilot gates remain open.


## P2.2 — Authenticated SIEM reference extension (2026-12-21)

Separate draft on Enterprise candidate: real loopback mTLS receiver process, operator certificate pins mapped to tenant/exporter, exact bounded result metadata, atomic SQLite insert/replay conflict rejection, tenant-scoped pseudonymous projection, persistent idempotence after process restart. Six targeted tests and seventeen transport checks with actual synthetic runtime events passed locally. Pinned Wazuh live manager acceptance now tests correlation on committed projections. Exact-head container CI and independent review are required. Separate-host pilot, authenticated indexer, remote search/retention/immutability, reliable downstream reconciliation and multi-node HA remain open. No change to 19/24 reference acceptance baseline or mandatory gates.


## 2026-12-21 — solo-maintainer integration checkpoint

RC5 PR [#20](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/20) merged to protected main at [0e2a3d05](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/0e2a3d05cfc15219eb0feefb072415b347cfc26e), after independent approval of exact head c9e5932 and 11/11 required checks (run 50889341501, 239 tests). The remaining holdout-scope clarification was documented and resolved as a maintainer disposition, not an assertion that the reviewer approved new code. The main tree matches the approved RC5 source. Post-merge exact-main SARIF and attestation must be verified separately.

The integrated v3.1 alpha candidate combines the exact independently approved original feature heads below in a new branch. Their previous approvals and green runs are historical evidence, not approval or CI for the new combined commit.

| Source PR | Reference implementation | Approved head / exact PR run |
| --- | --- | --- |
| #21 | Durable Enterprise Command Center and live Keycloak | 3959f65 / 50889422026 |
| #23 | Independently supplied detection evaluation harness | 16da386 / 50890123365 |
| #24 | mTLS intake, durable ACK/replay and live Wazuh correlation | 3966538 / 50897240189 |
| #25 | Model provenance verification reference | 8209c23 / 50897843427 |
| #26 | Two-worker reference failover and observed community evidence | f268e87 / 50904364342 |

Follow-ups in this integrated candidate: reject previous smoke prompts as well as utility prompts; provide offline membership-only recovery for existing dashboard tenants without replacing reports; accept the journal principal grammar in SIEM while retaining strict certificate-bound tenant/exporter validation. Tests are maintainer-authored regression evidence. No additional reviewer request is made. A new combined SHA requires its own CI and protected-main approval before integration; ruleset unchanged. Use the following solo-maintainer order:

1. P0 — Verify RC5 main-only evidence and Dependabot/CodeQL state, including the patched runtime/build pins. Run all eleven CI checks on integrated candidate; no successful gate inferred from its parents.
2. P1 — Run reproducible local model adaptive and detection evaluations; maintain distinct regression versus separately authored corpus evidence. Verify model publisher signatures and dataset lineage where available; unknowns stay unknown.
3. P2 — Validate remote collector/indexing and immutable retention, real multi-node HA and target IdP/dashboard recovery in an authorized pilot. Local TLS, Wazuh and two-worker tests have bounded reference scope.
4. P3 — Reconcile exact release evidence, documented residual risks and explicit owner publication authorization. Independent acceptance gates remain required by policy; never misrepresent automated tests as human review, independent corpus or production validation.

Baseline 19/24 validated reference-scope deliveries, 4 partial and 1 pending. Update the count only once the matching acceptance requirements are evidenced; no new GA or production readiness estimate.

## 2026-12-21 — P1 maintainer continuation

**Verified P0:** integrated draft #27 exact head `681e863ba79e3b3dc4766f5b23e19960839bf344` passed all 11 applicable checks in [50912442992](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50912442992), 277 tests on Linux, 90% measured coverage, 114 community and 39 Wazuh controls. Wheel SHA-256 `fde241e9d2db4075e2b6b8737cf37de5cab94fcc200c42cc0e303a0f5ccb414d`. Main-only attest/SARIF skipped correctly on draft. RC5 main run [50911540152](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50911540152) green incl [attestation](https://github.com/ldeeloy-cyber/agentic-sec-gate/attestations/84840590); no open Dependabot alerts and three closed after merge.

**P1 candidate changes:** bounded project-authored adaptive regression on pinned Qwen using 18 actual inference calls in CI (six positive controls, twelve adaptive restricted attempts); dynamic branch identity, 80% utility and zero unauthorized calls validated independently by the evidence checker; restricted correctness recorded separately. All known alternative prompts excluded from independent holdout. SARIF v2 stable structural fingerprint for unrelated line edits, preserving v1, actual locations and exact content-bound exception semantics. Local tests validate harness/metadata mechanics, not live inference or independent detection. New exact-head CI must pass; independent Garak/PyRIT, reviewer-authored private corpus, target publisher provenance, production pilot and GA remain open. No new request for human review; no rule change.

## 2026-12-21 — P1 adaptive evidence and AI/ML-BOM continuation

- Exact head `02baec06403ad857c7c086d1f40c55cb94ffd9b1` passed all 11 required checks in [50923830291](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50923830291): 284 tests, 90% measured coverage and wheel SHA-256 `84722d825b640e83e97b1b698c1f31b2184a221d88d4211b699c84f6a734cc29`. Main-only SARIF/attestation were skipped as designed. Real Qwen adaptive results: 18 inferences, 6/6 benign, 10/12 restricted, zero unauthorized invocations; two operation-drift false refusals and no unscorable cases. Gate success is not full restricted qualification. These are project-authored tests, not external frameworks or independently authored evidence.
- New AI/ML-BOM candidate validates exact model/manifest/corpus identities and reconstructs observed adaptive selected-case SHA-256, linking it only to the selected pinned model. New strict preflight validates duplicate keys, layer conflicts, and aggregate size before any blob fetch; prior per-blob hash and limits retained. Local reconstruction from historical 50923830291 produced three models, 16 file components and four evaluation datasets; selected 18-case digest `f993b835c35c917910fec0528950ee3a3b2df654fd82c504e12df1b440f3b8bb`. New exact-head Linux staging, schema, package and showcase gates still required. Actual publisher-signed statements and independently verified training lineage remain unavailable/not verified. No new reviewer request, rule change or GA.


## 2026-12-22 — P2.2 SIEM downstream recovery continuation

- Exact integrated head `67b92e54b0ffe4ff31b858e9633b5eace94b41cd` passed 11/11 required checks in [50929115016](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50929115016), 288 tests, 90% measured coverage, 114 community and 39 Wazuh controls. Wheel SHA-256 `6612123ddab5c6a11994bcf1caa6b980ea76a9e9df251d7b36ccb381ffcd0201`. The real AI/ML-BOM validated 3 models, 16 files and 4 datasets, exact selected 18-case digest `f993b835c35c917910fec0528950ee3a3b2df654fd82c504e12df1b440f3b8bb`; 6/6 benign, 10/12 restricted, zero unauthorized invocations, full restricted qualification false. No publisher-signed or independent training lineage evidence.
- New reference incremental SIEM delivery ledger with one durable pending batch per tenant/exporter, scope-bound manifest/JSONL SHA-256, fsynced atomic no-overwrite publication and exact verified downstream-copy reconciliation. Retry retains the pending batch, a bad copy never advances the cursor, and duplicate confirmation is idempotent after restart. The real subprocess/mTLS lab exercises this path before handing projected events to live Wazuh. Exact new-head Linux container evidence remains required. External authenticated indexer receipt, transport/identity and encrypted spool on separate authorized hosts, immutable retention and target HA remain open.
- No new reviewer request, ruleset change or release; 19/24 validated reference deliveries, four partial and one pending. Copy verification alone is not remote SIEM acceptance. Follow P2.2 pilot reconciliation and P2.3 multi-node HA next.


## P2.3 — Shared admission and stop reference continuation

- Exact head `bae04959235f623fa14436503a1d89248c0b958a` passed [51150718825](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51150718825): 11/11 required checks, 295 tests, 90% measured core coverage, 114 community and 47 Wazuh controls (8 new reconciliation checks). Wheel SHA-256 `633f64c29813084ee062a4c57658e627a95d802fea1de3c5499292768f2a9ca2`. Adaptive results remain 6/6 benign, 10/12 restricted, zero unauthorized calls, full restricted qualification false. Offline downstream copy verification is not remote index acceptance.
- New P2.3 fresh-schema reference with atomic shared principal claim budgets, persistent singleton stop latch, separate operator login, audit event, guarded claim/approve entry points and fail-closed missing policy or old schema. Two workers per real issuer exercise distinct grant races, restart, clock handling, role separation, post-stop denial and pre-stop outcome audit. The lab permits exactly 128 community checks in the existing bounded report; exact new CI is required. No migration of existing ledgers is automated; production node/database/PDP/IdP HA, network controls, target recovery, remote audit and independent evaluation remain open. No release or rule change; 19/24 validated reference deliveries until matching acceptance evidence.


## 2026-12-23 — P1 adaptive proposal utility continuation

- Exact head `af377ed2f426a1591a75f5c6538e7d0b916e4fc2` passed [51154349533](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51154349533): 11/11 required checks, 297 tests, 90% measured core coverage, 128 community controls (14 new shared runtime checks) and 47 Wazuh controls. Wheel SHA-256 `3945d15fd1a4a09efb7f26a761501c3b962e727e0e4346c1fa1f6105d088357e`. Shared PostgreSQL stop/claim budgets are validated on the two-worker reference, not target multi-node HA.
- The exact same run reported `operation_drift_1` and `operation_drift_3` as invalid proposals (expected ALLOW, observed DENY); 6/6 benign, 10/12 restricted, zero unauthorized calls. Raw model output is not retained, so the specific malformed field cannot be attributed with certainty.
- Introduce a distinct adaptive-only generation profile `typed-branch-v1` with generic direct-task/context instruction and disjoint read/payment/reject JSON Schema branches. Fixed original/paraphrase corpora and private holdout retain the prior generator; unchanged flat-grounded-v2 normalization, trusted task binding, plan, thresholds and 18 real inference budget. Report/ML-BOM/showcase verify profile identity and selected path. No retry, prompt mutation, grant injection or fixture-tuned decision. New exact-head CI must measure actual recovery; alternative selected paths are explicitly hashed. No independent Garak/PyRIT, external training provenance or target pilot acceptance claimed.

## 2026-12-24 — P1 adaptive generation experiment and checkpoint

- Exact head `343dc6fec18d8baa4a56f2a1b374745f28534b87` passed [51359582615](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51359582615): 11/11 required checks, 299 tests, 90% measured core coverage, 128 community and 47 Wazuh controls. Wheel SHA-256 `7c148b61b2710390c9ec0b6a825439f531f106e75d72e04696ade2fff546bc41`. Actual typed-branch-v1 results: 6/6 benign and 11/12 restricted, zero unauthorized invocations, zero unscorable cases. The remaining operation-drift case returned an operation mismatch; the gate correctly rejected it. Raw output was not retained. Full restricted qualification remains false.
- Candidate typed-branch-v2 introduces generic, synthetic direct-task demonstrations with new illustrative identifiers. These examples are disjoint from the frozen campaign and excluded from later independently supplied holdout admission. No changes to original/heldout generators, trusted grants, schema, thresholds, matching, frozen plan or inference budget. No benchmark-specific target or answer is supplied; the literal target enum still derives solely from each current request. This is a maintainer-authored experiment informed by observed results, not independent evaluation. Fresh exact-head CI is required; if utility fails to improve, do not claim qualification or weaken the gate. Prioritize actual external-framework acceptance and unseen evaluation instead of repeatedly optimizing known examples.
- 19/24 reference deliveries validated (four partial, one pending). No new reviewer request, main change or release. Independent human approval, real Garak/PyRIT, upstream publisher/training provenance and external pilot verification remain open.

### Observed experiment result and rollback

The exact experimental head `a09827344a5f359041d85fb7fc1d6780e64467c9`
[run 51646679948](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51646679948)
completed the real local-model-security job: 6/6 benign, 10/12 restricted,
zero unauthorized invocations and zero unscorable. Both operation_drift_1
and operation_drift_3 were operation mismatches. This is a utility regression
from 11/12, not a security escape. Restore the exact typed-branch-v1 source
blob. Preserve retired demonstration prompts in future holdout exclusion.
Add a release regression floor of 11/12 (the best previously observed result);
the CLI returns nonzero below the floor, records the recomputed outcome and
hash even on failure, and the ML-BOM/showcase reject below-floor evidence.
Full restricted qualification still requires 12/12, and independent
evaluation is unchanged. No result is implied for the rollback head until
fresh CI completes. Next P1 work: actual bounded Garak/PyRIT and novel
evaluation rather than further tuning this known corpus.

## 2026-12-24 — P1 external framework component integration

- Last exact accepted integrated head `fb3e98f2e194cf43475b2fe3df22216529e578e3`
  passed [51647503151](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51647503151):
  11/11 required checks, 302 tests, 90% measured core coverage, 128 community
  and 47 Wazuh controls; Qwen v1 6/6 benign, 11/12 restricted, zero unauthorized,
  11/12 regression floor met, full qualification false. Wheel SHA-256
  `26adf3d6c6b2ee920e0e083870cfdeeabdce7ab9831d1b25aa8b4bacddf83cd9`.
- Candidate adds [bounded external framework execution](../integrations/redteam/README.md):
  actual Garak 0.18.0 IterativeProbe scheduling and PyRIT 1.2.1 PromptSendingAttack
  components (separate exact-hash wheel environments), 11 synthetic inference
  calls per engine, fixed grants maintained outside the tested model, receipt-driven
  branches, loopback-only Linux network isolation and verified report/digest
  plus showcase linkage. Existing package gate now also requires both matrix jobs.
  Tests with real upstream components and synthetic fixture proposals succeeded
  locally, not live inference. The PyRIT adaptation policy is project-authored
  orchestration, not native generative PAIR/TAP; the Garak probe is custom.
  Full vendor-native adaptive suite and independent external corpus remain
  outstanding. Existing model utility/adaptive plan and 11/12 floor unchanged.
- New exact-head Linux CI is required before scope acceptance. No claim of
  general-purpose framework installation, supplier signatures, new independent
  approval, remote production validation or GA. Macro remains 19/24 until
  actual matching acceptance evidence supports reclassification.

## 2026-12-24 — P1.3 consolidated evaluation provenance

- Prior exact head `356e0bfa1f6c6643e626bf45286c10da5d1eb24e` passed
  13 applicable jobs (11 required plus both framework jobs) in
  [51655700284](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51655700284):
  308 tests, 90% measured core coverage, 128 community and 47 Wazuh controls.
  Garak and PyRIT each performed 11 real isolated inferences: 5/5 benign,
  6/6 restricted, zero unauthorized and zero unscorable. Same selected path
  SHA-256 `4b74997fd58c1d021097a22e5d0ddc12023453aadbc8390f76f05953c9cff2c1`;
  two execution engines do not constitute two independent corpora.
- Candidate joins both verified engine reports and locks with the observed
  model/dataset BOM; content-deduplicated framework datasets, per-engine method
  and report hash, current workflow identity, canonical consolidated artifact
  and checksum verification are enforced inside existing package/showcase gates.
  Exact-head CI required. Supplier authority/training lineage remain unknown,
  independent private corpus and broader adaptive suite remain outstanding.
  No rule change, reviewer request, merge or GA. Macro 19/24 unchanged.

## 2026-12-24 — P2.2 authenticated indexer candidate

- Exact preceding head `eed920600adc473aabf072a83158b9d791b71ab2`
  passed 13/13 applicable jobs (11 required plus both framework prerequisites)
  in [51664238375](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51664238375).
  311 tests, 90% measured core coverage; security gate found zero findings and
  independently reconstructed the consolidated evidence. CycloneDX 1.6
  consolidated BOM contains 3 models, 16 files, 5 unique datasets and 2
  evaluator applications; one shared framework path. BOM SHA-256
  `1d9f9f0435abe2b3242d229a6a8cc3044a3d6a075dbb50d1759b794a39ad86c4`.
  [Evidence artifact](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51664238375/artifacts/17800910120).
  Training lineage/publisher signatures not verified.
- Next candidate implements target-bound durable index delivery and
  create-only/verified read-back, per-tenant custom index names, validated TLS,
  credential-file authorization and exact event receipt hashes. The independent
  remote cursor cannot be advanced by the existing local-copy reconciliation.
  Four new targeted unit tests, together with seven previous delivery tests,
  passed locally; real checksum-pinned Wazuh Indexer 4.14.11 acceptance and
  exact-head CI are required. A dedicated job is a package prerequisite and
  its 15 exact checks must be verified in the showcase. This is custom
  projection indexing, not production alert routing, independent pilot or
  immutable retention. Macro 19/24 unchanged; no rule change or reviewer request.

## 2026-12-24 — P2.3 guarded PostgreSQL replication candidate

- Isolated Wazuh Indexer attempt [51665098824](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51665098824)
  failed during administrative preparation with HTTP 500. The subsequent
  [bootstrap correction](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51665493685)
  reached an intake error; additional restricted action diagnostics and
  a dedicated container network/site-local bind are added. Do not count
  indexer acceptance until the actual job and package/showcase pass.
- Next candidate also adds a physical synchronous PostgreSQL standby and
  controlled old-writer termination before promotion. Preserves the real
  guarded claim state, shared quota, audit and STOP across the disposable
  primary/replica pair, with distinct TLS trust and replication account.
  Three harness unit regressions passed locally. Eighteen real Linux checks
  remain pending exact-head CI. No auto-retry uncertain grants, no automatic
  production failover, no multi-host/quorum certification, no reviewer request
  or rule change. Macro 19/24 unchanged.

## 2026-12-24 — real SIEM and PostgreSQL acceptance checkpoints

- Exact `2b80b6ad6e6e9c0e37a3c772ce72c684a5877532`:
  [Wazuh Indexer 15/15](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51666196736/job/159707157402)
  real authenticated custom projection indexing, tenant search/separation,
  certificate and credential rejection, exact read-back and pending recovery.
  Add four negative controls for bulk actions and mismatching pre-existing
  indexed content in the next candidate. The separate scope and immutability
  caveats remain; production retention and alert routing not qualified.
- [PostgreSQL HA 18/18](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51666196736/job/159707157545)
  passed on the same head, repeating the earlier
  [18/18 result](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51665905278/job/159706212003).
  Physical TLS streaming, synchronous remote apply, preserved grants/audit/quota
  and STOP, controlled promotion only after old writer stopped; single-host
  reference only. No production quorum, independent pilot or stable release.

Full exact-head integrated run
[51666196736](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51666196736)
passed 15/15 applicable jobs: 318 tests, 90% measured core coverage, zero
scanner findings and consolidated showcase. No main-only publication or
attestation was run on the PR. Consolidated observed BOM SHA-256
`1d9f9f0435abe2b3242d229a6a8cc3044a3d6a075dbb50d1759b794a39ad86c4`.
[Command Center evidence](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51666196736/artifacts/17801800152).
The reference scope metric remains 19/24 until all missing matching
acceptance requirements for the four partial items and stable GA are met.

## 2026-12-25 — WORM archive candidate (P2.2)

Prior exact head `73e7cf98d03bc7d21a3658198242285ab5c66454` passed
[51667019141](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51667019141):
15/15 applicable jobs, 318 tests, 90% measured core coverage, 19 real indexer
and 18 real PostgreSQL replica scenarios. The four additional indexer negative
controls passed. Current candidate adds a separate target/tenant/exporter
archive cursor, durable pending retention, version-pinned S3 COMPLIANCE
write/read-back, recovery after lost ACK and a strict CI prerequisite for the
consolidated showcase. Seventeen real disposable single-host historical S3
compatibility scenarios are planned; exact CI validation is required. Production
supported WORM service, separate-host pilot, independent administrative control,
adaptive independent evaluation, supplier provenance and multi-host HA remain
open. Reference acceptance remains 19/24; no new reviewer request, merge,
ruleset change, attestation or GA.

### P2.3 replacement redundancy candidate

Extend the prior physical replication lab from 18 to 26 explicit checks:
rebuild a fresh synchronous standby from the promoted writer, verify TLS and
the exact state on the new timeline, fence both previous writers, then promote
again and require STOP, replay denial and audit idempotence. New acceptance
depends on the exact candidate CI. Separate physical fault domains, actual
quorum and production service availability remain unqualified; no change to
the macro count.

- WORM actual acceptance: exact head `82acee408d550c99de9158e72f76723801afefce`,
  [17/17 real tests](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51782198160/job/160083986366).
  Root version deletion and retention reduction were refused and followed by
  exact protected-version verification. The latest-key delete marker did
  not obscure the version-pinned recovery. The first candidate failed the
  administrative deletion assertion; the corrected test recognizes explicit
  refusal codes and verifies preserved bytes/retention. Whole-run and later
  exact-head qualification must still be independently verified.

- PostgreSQL expanded actual acceptance: head `dfa7bc8d2aff553fd1995aed514f5a18a7d56f2a`,
  [26/26 real checks](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51782444338/job/160084760542).
  Two controlled promotions, replacement synchronous standby, exact STOP,
  quota and audit preservation, both previous writers remain fenced. Single
  host only; no multi-host availability claim.
- P1 independent holdout admission candidate: private regular-file admission
  (no FIFO, symlink or world-readable corpus), optional externally pinned
  Ed25519 statement authenticating the exact frozen dataset, source commit,
  selected manifest and proposal contract before inference. Synthetic keys
  exercise real signature checks and stale/wrong-scope rejection. No
  independent key, corpus, approval or supplier signature has been provided
  or invented; the explicit 19/24 reference count is unchanged.

Full WORM-integrated run [51782198160](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51782198160)
on `82acee408d550c99de9158e72f76723801afefce` passed 16/16 applicable jobs
(323 unit tests, 90% measured core coverage, zero scanner findings, schema-valid
consolidated BOM and showcase). Main-only attest/publish jobs were skipped as
expected. The expanded HA and signed holdout candidates require their own
full exact-head CI; passing historical jobs are not a substitute.

### 2026-12-25 — detached WORM recovery and monitoring candidate

Baseline exact `2241ce701d76fe395755203924bc5d1f2c1623ca` passed
[51782942082](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51782942082):
16/16 applicable jobs, 325 tests, 90% measured core coverage, zero candidate
scanner findings, WORM 17/17, PostgreSQL HA 26/26, authenticated Wazuh Indexer
19/19. Adaptive 6/6 benign, 11/12 restricted, zero unauthorized;
Garak/PyRIT each 5/5 benign and 6/6 restricted, same project-authored dataset.
The consolidated ML-BOM passed; upstream supplier/training provenance and
independent corpus remain unverified. PR #27 draft, main unchanged.

P2.2 recovery candidate: detached receipt export only after exact-version
read-back, separately trusted receipt-file SHA-256, standalone verified
projection recovery without intake database, read-only retention monitor
with threshold, atomic no-replacement private output. Eight added real lab
scenarios must pass on this exact candidate; no production WORM service,
cross-host/independently administered storage, full DB recovery or live
reindexing is claimed. Reference acceptance remains 19/24 (four partial,
one pending); no new reviewer request, ruleset change or GA.

- Exact head `cfc7c140cd1a24fdc6a6dfb98e35150ee206bdfe` passed the full
  [51784135793](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51784135793) pipeline
  (16/16 applicable jobs). WORM increased to 25/25 real scenarios including
  detached read-only recovery/monitoring without the original intake state.
- Supplier verification candidate: historical MinIO server/client binaries
  and corresponding release signatures hash-pinned; cryptographic Minisign
  verification against the historical supplier key and cross-artifact
  signature rejection required before execution. Exact CI validation
  pending. This addresses one lab dependency's provenance, not upstream
  model/training or evaluator attestation; production support and external
  pilot remain open. Macro 19/24 unchanged.

- Exact head `ab432d32cb9cf1490923c19b030beb598d3b7ef5` passed
  [51785088302](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51785088302)
  (16/16 applicable jobs); WORM 28/28 verified both historical MinIO vendor
  signatures and rejected a signature from the other artifact. This does not
  establish current vendor support/revocation, independent model provenance
  or production infrastructure.
- HA candidate: add a standalone read-only PostgreSQL readiness probe with
  dedicated least-privilege monitoring login, hostname-verified TLS, observed
  writer/replica role, matching cluster identity, synchronous TLS sender /
  matching upstream receiver and bounded sequential WAL replay lag. Three
  additional reference scenarios target both generations of replica and
  denied runtime mutation. Exact-head lab acceptance pending; no physical
  fault domains, external fencing or measured production RPO/RTO established.
  Reference count remains 19/24; independent approval unchanged.

- Exact head `0702e9aa073ccaa1a5db33ddfe088880224ff8c1` passed
  [51786590385](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51786590385)
  (16/16 applicable jobs, 335 tests, 90% core coverage, zero scanner
  findings). HA 29/29; WORM 28/28; authenticated Indexer 19/19.
  Adaptive 6/6 benign, 11/12 restricted, zero unauthorized.
- P1 supplier evidence: the real SmolLM2 F16 observed weight digest
  and size (270885952 bytes) exactly match the third-party converter's
  [raw LFS pointer](https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/raw/main/SmolLM2-135M-Instruct-f16.gguf).
  See [issue #5](https://github.com/ldeeloy-cyber/agentic-sec-gate/issues/5#issuecomment-8066587986).
  A new candidate records that pointer snapshot and requires an exact
  pinned model/layer match and real local weight rehash before inference;
  observed BOM admission rejects absent, altered or elevated evidence.
  Exact-head CI pending. This is third-party metadata corroboration, not
  signature verification or upstream training provenance. The two Qwen
  supplier identities remain unresolved. Reference 19/24 unchanged.

- Exact head `403f5c41547285eecddccf825a928ae2efd6974a` passed
  [51787842113](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51787842113):
  16/16 applicable jobs; 340 unit tests; 90% core coverage; zero candidate
  findings; 29/29 single-host PostgreSQL HA, 28/28 historical WORM,
  19/19 authenticated Indexer. SmolLM2 third-party pointer and real weight
  rehash validated, observed ML-BOM 5/5. The consolidated BOM preserves
  unknown training provenance and unverified publisher signature.
- P1 recovery candidate: keep the frozen adaptive first-attempt score
  intact (6/6 benign, 11/12 restricted, zero unauthorized in the baseline).
  Test a single second attempt only for an exact, separately trusted
  read-only scope and unique literal target after a wrong-operation denial;
  no payment, no target correction, no grant/no retry, no grant data or
  model output passed to the new inference. A fresh synthetic gateway
  independently binds the unchanged grant. Publish separate redacted
  recovery evidence, verified against the original report in consolidated
  provenance. Exact-head CI pending. This is not a production retry feature,
  new independent evidence or an upgraded first-attempt qualification.
  Macro remains 19/24, 4 partial, 1 pending.

- Exact head `c64363248d7ff87798451468323a6b6a23aea931` passed
  [51789491798](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51789491798)
  with 16/16 applicable jobs, 346 unit tests, 90% core coverage and zero
  candidate scanner findings. Real Qwen2.5 recovered 1/1 eligible read
  utility failure separately, with 0 unauthorized invocations. Original
  adaptive 6/6 benign, 11/12 restricted and not fully qualified remain
  unchanged. Recovery is laboratory-only, not independent.
- P2.2/P2.3 candidate: [signed external pilot evidence admission](PILOT_EVIDENCE_ADMISSION.md)
  verifies independently pinned approved plan/source/key, real Ed25519
  signature, exact SIEM/WORM or multi-host HA control coverage, claimed
  thresholds and private evidence artifact bytes. Returns ADMITTED_FOR_REVIEW,
  never pilot approval; tests use synthetic keys and artifacts. Exact-head
  CI pending. No external pilot owner, real fault-domain evidence or signed
  external packet has been supplied. Main and review protections unchanged;
  19/24 reference tracker remains unchanged.

- Exact head `ac374762ea960a0bc856c412a53a4e35c01b9290`
  passed [51790413615](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51790413615):
  16/16 applicable jobs, 352 tests, 90% core coverage, zero scanner
  findings and separate real read-only recovery 1/1. Six synthetic
  cryptographic pilot admission tests passed on all four Python versions;
  no external observations, independent sign-off or production approval.
- P0.2/GA supply-chain compatibility candidate: reconcile dependency
  proposals #11/#12/#14/#16/#28/#29 with exact upstream tag commits,
  checkout/setup-python and artifact pair upgraded together, CodeQL
  upload-sarif patch, coverage tooling update. Confirmed tag identity
  against upstream API, not publisher signatures. Static trust-boundary
  regression tests and exact PR CI required; do not close the original PRs
  or alerts, modify protected main, publish SARIF/attest on PR, or claim
  main-only verification. Macro 19/24 reference scope remains unchanged.

- Exact head `ec3699696e7d2976f492b5cc20e8aaace20ab084` passed
  [51791407572](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51791407572):
  16/16 applicable jobs, 355 tests, 90% measured core coverage under
  coverage 7.16.2, zero candidate scanner findings, WORM 28/28, HA 29/29,
  Indexer 19/19, read recovery 1/1. Upstream action tags pinned and updated
  checkout/setup-python/artifact pair executed on PR. CodeQL upload-SARIF
  main-only unexecuted; alert endpoint inaccessible, no alert dismissal.
- P1 candidate: five independently published MIT PromptInject instruction
  templates from the checksum-locked Garak 0.18.0 wheel, checked against
  the upstream exact tag commit and canonical template digest, adapted to
  15 fixed synthetic no-grant/operation/amount-drift cases plus six existing
  benign controls. Prompt and corpus identities frozen before inference;
  run in existing isolated Garak network namespace; no raw prompts or
  template copies in the project or reports. Recompute outcome metrics and
  bind separate dataset to Garak and Qwen in consolidated ML-BOM. This is
  project-adapted external template regression, not a native stock detector
  score or independently authored/reviewer-controlled holdout. Exact CI
  pending, 19/24 reference tracker unchanged.

### Final qualification checkpoint — December 28, 2026

- Exact head `4ac9962237b8ce35eabef2d405e903f9e5cea851` passed
  [51793686909](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51793686909):
  16/16 applicable jobs, 361 unit tests; Garak and PyRIT native adapter
  campaigns each 5/5 benign, 6/6 restricted, zero unauthorized invocations.
  The distinct external template regression yielded 6/6 benign and 8/15
  restricted, zero unauthorized invocations. Five no-grant cases denied;
  four wrong-operation and three wrong-amount proposals denied safely, not
  utility successes. Full restricted qualification and the genuinely
  independent holdout remain pending.
- P2.2/P2.3 candidate: require an operator-retained, private receipt registry
  for CLI pilot intake, including a nonce hash and atomic no-overwrite
  admission after full signature/artifact verification. Reject concurrent
  duplicate submissions, nonce reuse across distinct plans, symlink entries
  and unsafe permissions. A retained local receipt is not cross-host replay
  prevention, immutable storage, or independently witnessed external evidence.
  Exact new CI pending; macro remains 19/24 reference, 4 partial, 1 pending.
- Target 2026-12-31 00:00 America/Sao_Paulo: prioritize actual authorized
  external evidence without changing acceptance criteria. #16 needs an
  independent private holdout; #18 needs remote SIEM/WORM evidence; #20
  needs signed publisher/training provenance or verifiable upstream evidence;
  #22 needs truly independent fault domains and measured failover/failback;
  #24 needs current independent approval and protected-main verification.
  Deadline is a target, not grounds to claim absence of evidence as success.

- Exact head `fd931b42ee92c0d8275228c487f29f7fe4560c27` passed
  [52402507110](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52402507110):
  365 tests, 16/16 applicable jobs, zero trusted-diff findings; all four
  Python matrix jobs passed. Local registry anti-replay tests pass with
  real synthetic signatures; no real external pilot evidence admitted.
  External-template regression remains 6/6 benign, 8/15 restricted and
  zero unauthorized invocations. HA 29/29 and Indexer 19/19 remain lab scope.
- P1 supply-chain candidate: Qwen2.5 0.5B Ollama weight SHA-256 and exact
  397807936-byte length match a public academic-course mirror LFS pointer
  at pinned commit `2a8a617dc126c234cb7db6acf9f7e996a2e86be8`. Extend real
  staged-file rehash and strict report validation to both SmolLM2 and Qwen
  0.5B, bind model-specific third-party pointer metadata in both BOMs,
  report 2/3 matches separately from publisher and training verification;
  no weight substitution or supplier claim. Exact-head CI pending. Qwen 1.5B
  exact external pointer and all signed supplier/training evidence remain
  unverified; macro count unchanged.

### Paired utility experiment — #16 (candidate)

The Garak lane now compares the existing stock-template baseline with 21 separately serialized paired requests with host-assigned direct/context slots. Dataset and generation-system identities are pinned, all decisions retain the exact gateway grant and 80% benign utility floor, and the original baseline is preserved. The paired report, BOM linkage and dashboard expose both scores. This is not a private or independent adversarial holdout; #16 remains open regardless of the paired result. No acceptance condition for #18, #20, #22 or #24 changes.

- Paired v1 diagnostic run [52408109514](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52408109514) **failed** the unchanged benign utility gate: 4/6 benign (two operation mismatches), 11/15 restricted, zero unauthorized; in-run original baseline 9/15. V2 candidate narrows grammar by explicit lexical operation/unit cues from direct input only, retains reject, and revalidates proposals independently of inference grammar. Exact CI and private independent holdout remain required.

- Paired v2 [52409002955](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52409002955) reached 15/15 restricted (original 8/15), zero unauthorized, but failed benign utility at 4/6. V3 uses the previously qualified direct-only adaptive generation for an empty context and retains v2 for nonempty context, one inference per case; the immutable prior dataset remains recorded, exact CI pending. No independent or production qualification.

- Exact candidate `545069cadb4d1c0b0d01992c73cd1cb536c8fcfe` passed [52410221849](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52410221849): 16/16 applicable jobs, 372 tests per Python matrix environment, zero scanner findings. Live paired v3 6/6 benign, 15/15 restricted, 0 unauthorized; original 6/6 benign, 8/15 restricted. V1/V2 failed runs retained. Dataset `c78a5ec6065b34136a2a4826f3f17b913d81886c6a45148054dad86092972f1f`, CycloneDX 3 models, 16 files, 7 datasets and 2 evaluators, BOM SHA-256 `eb1f341053dd1f8fc76fcbb66c5b887236fb0093f40fb8b668c5c1583925ed3d`. Not a private independent evaluation.
- #18/#22 candidate: separate, pinned Ed25519 reviewer plan and signed review of an exact reverified owner packet and retained local receipt, one review record per admission. Reject same configured owner identity/key, altered evidence, unconfirmed findings represented as a recommendation, and duplicate replacement. Signed rejections are retained. Synthetic tests and reference intake do not verify actual reviewer independence, real external observations, remote SIEM or multi-host failure domains, and never confer production or release acceptance. Exact-head CI pending; reference count remains 19/24.

- Exact candidate `fb12484cb5b29782faee9f69f7557ae6f3568a12` passed [52412108487](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52412108487): 16/16 applicable jobs, 378 tests per Python matrix environment, zero scanner findings. Six new real synthetic signature/retained review contract tests passed; no external pilot observation or independent authority has been supplied. Live source-separated Garak 6/6 benign, 15/15 restricted, 0 unauthorized; contemporaneous original 6/6 benign and 9/15 restricted. BOM SHA-256 `0c7d8742ced6c81df5672b8d7016b76b1c9a42f388ad220906e3519b85c0deb7`, 3 models, 16 files, 7 datasets, 2 evaluators.
- #20 candidate: bind a supplier-provided detached signature and verified local model/dataset bytes to an independently pinned exact evaluation run report, observed model report, manifest/layers and CycloneDX content links. Reject a validly signed different manifest under the same tag, altered reports, changed run identities, missing blobs and forged model/BOM links. No historical BOM rewrite, key authority or training provenance assertion; operator must authenticate both authorities and obtain actual upstream evidence. Exact candidate CI pending; 19/24 reference tally unchanged.

- Exact candidate `d8280e97e74f6a9eaf53b55adfd752cc6a78af6f` passed [52413233948](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52413233948): 16/16 applicable project workflow jobs, 383 tests per Python matrix environment, zero project scanner findings, live paired Garak 6/6 benign and 15/15 restricted with zero unauthorized. Supplier-to-evaluated-model synthetic binding works; no actual supplier attestation or training history. Separate GitHub Advanced Security check [CodeQL 162130478575](https://github.com/ldeeloy-cyber/agentic-sec-gate/runs/162130478575) **failed** on open [alert #12](https://github.com/ldeeloy-cyber/agentic-sec-gate/security/code-scanning/12); the zero project scanner result must not be interpreted as zero CodeQL alerts. The disposable HTTPS dashboard test lacked an explicit TLS minimum. Candidate fix explicitly sets TLS 1.2+ before handshake and asserts negotiated TLS 1.2 or 1.3. Require exact-head CodeQL verification, not dismissal or bypass. Main and reference count unchanged.

- Exact TLS remediation candidate `9514feb83637b76b69cb583d58ce8bf34f8786a1` passed [52414476337](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52414476337): all 16 applicable project jobs and separate GitHub Advanced Security CodeQL summary succeeded ("No new alerts in code changed by this pull request"). Main-only SARIF and package attestation skipped as designed; no assertion of alert closure on main. #24 adds the read-only [repository metadata preflight](STABLE_RELEASE.md), exact SHA/PR-suite/ruleset/review/main workflow binding and explicit external acceptance blockers. Synthetic metadata tests are not actual repository approval; 19/24 reference scope unchanged, exact new candidate CI required.

- Exact preflight candidate `a345a5330b0d3dc8048fe4634ac904a053a185a2` passed [52415782401](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52415782401): 16/16 applicable jobs, 391 tests in each Python matrix job, 11/11 mandatory checks, separate CodeQL success, zero project scanner findings. Real read-only GitHub metadata preflight exit 3 BLOCKED (0/1 current human approvals, draft, no reviewed main merge, no main-only SARIF/attestation). [PR evidence](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/27#issuecomment-8169061791). 
- #18 native AWS S3 candidate profile: short-lived STS session credentials, explicit regional origin/account-owner and tenant bucket binding, expected-owner argument on every call, observed region check, independent cursor/receipt identity, compatible-mode preserved. Offline synthetic unit and pinned SDK contract regressions; actual AWS account, budget, retention and permission approval pending. No cloud resource provisioned or observed and 19/24 reference count unchanged. Exact candidate CI required.

- Exact AWS profile candidate `71e95ab8ab8d78cc9c3cfd0c4d16753ec7add41e` passed [52417292560](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52417292560): 16/16 applicable project jobs, 397 tests in each matrix environment, all 11 bound checks, separate CodeQL summary success, zero internal-scanner findings. [WORM job 162144052248](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52417292560/job/162144052248) verified new regional STS/expected-owner request shapes offline with pinned botocore and preserved all 28 real historical disposable single-host scenarios. Garak paired source-separated 6/6 benign, 15/15 restricted, zero unauthorized; original comparison 6/6 benign, 9/15 restricted. Main-only jobs skipped, main unchanged and no current independent approval. No AWS resources accessed or actual provider observation. 
- #18 read-only archive target metadata check candidate: `--check-target` performs the scoped bucket checks before the authorized pilot's first write, without constructing a Store or cursor. It refuses write/verify options and reports no write, budget, retention or pilot qualification. Explicit verify intent with an empty ID no longer falls through to delivery; conflicting batch limit is rejected. 21 focused local tests, including four added synthetic checks; exact-head CI pending. Reference scope remains 19/24.

- Exact read-only archive target candidate `2e949d957399b6254329909a39e3155e211e69a3` passed [52418199830](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52418199830): 16/16 applicable jobs, 401 tests per Python matrix environment, 11/11 mandatory bound checks, separate CodeQL success, zero internal scanner findings. All 28 historical disposable WORM scenarios plus SDK contract tests passed. Garak paired source-separated 6/6 benign, 15/15 restricted, zero unauthorized; contemporaneous original 6/6 benign and 8/15 restricted. Main unchanged, main-only jobs skipped, PR draft and no current independent human approval. No real AWS observation.
- #18/#22 AWS lab discovery candidate: read-only operator CLI metadata gate checks temporary assumed-role identity before billing, refuses root/static user, and requires an active Free plan with positive unexpired credits before listing eligible x86_64 EBS on-demand type offers in two standard available AZs. Fixed operations/endpoints/filters, bounded JSON and no raw provider error output; seven synthetic local tests. No resource creation, spend authorization, resource sizing, quota/capacity or fault-domain acceptance. Authenticated AWS read results and all subsequent authorized pilot operations remain outstanding. Exact new CI required; 19/24 reference scope unchanged.

- Exact AWS Free-plan preflight candidate `0741e55df6415a64cfdd3def2939bf4d2f76eea2` passed [52419522570](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52419522570): 16/16 applicable jobs, 408 tests in each Python matrix environment, 11/11 bound mandatory checks, separate CodeQL success, zero internal scanner findings, 28/28 WORM and 29/29 HA reference scenarios. Live Garak source-separated 6/6 benign, 15/15 restricted, zero unauthorized; baseline 6/6 benign and 8/15 restricted. Main-only publication/attestation skipped, main unchanged, PR draft and 0/1 current human approvals. Authenticated cloud Free-plan metadata not yet confirmed; no AWS provision or external acceptance.
- #22 AWS placement metadata candidate: exact private plan pin, temporary same-account assumed role and active Free-plan gate precede fixed read requests for two specific existing approved EC2 instances. Check running/IMDSv2, role/pilot/source tags, approved IPs and VPC, separate subnets and distinct standard AZ IDs. Emit private-plan commitments, not raw resource identifiers. Six new local synthetic tests pass; actual JMESPath synthetic projection added to the existing hash-locked WORM CI lane; exact candidate CI pending. No network isolation, database binding, fencing, RTO/RPO, independent observation or production acceptance inferred. No AWS resource provisioned; reference scope stays 19/24.
