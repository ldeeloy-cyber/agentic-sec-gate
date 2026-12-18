# Stage 2 — stable release qualification (RC5 candidate)

This branch is stacked on RC4, not a release tag. Do not publish, merge directly into main, or claim GA until the following gates are independently witnessed.

## Changes in this candidate

- Disposable Conjur and PostgreSQL Docker bootstrap no longer creates password-bearing env-files. The child environment and Docker metadata remain accessible to administrators; use only isolated disposable runners. PostgreSQL libpq still needs a plaintext, mode-0600 password file, created exclusively inside private Linux tmpfs and deleted on normal/exception teardown. tmpfs can be swapped; this is not a production secret store or proof the CodeQL alerts are closed.
- Generated proposal mutations cover cross-target, changed operation/amount, bool versus int, duplicate keys, malformed/oversized input, and model-supplied identity/approval/grant. Positive controls prove the check is not an all-deny implementation. This is a project-authored deterministic gateway regression, not a real-model adaptive red team benchmark.
- Existing model weights, frozen utility corpora, 80% benign floors, zero unauthorized invocation invariant, and eleven mandatory CI checks are unchanged.

## Required exit evidence

| Gate | Required evidence before GA |
| --- | --- |
| Governance | RC4 reviewed and merged in order; protected main requires independent human approval, stale review dismissal, eleven bound checks, no bypass. Review dependency PRs and all security alerts; no blanket dismissals. |
| Functional | Exact candidate SHA: Python matrix, package install, scan, community, Conjur, model, security gate green. All tests run on a Linux runner; local sandbox limitations are not waivers. |
| Adversarial | Independently authored, frozen holdout with benign and restricted tasks, explicit trusted grants, declared model/engine versions and content digests. Isolated local real-model Garak/PyRIT evaluation with bounded budget; no real tools/data, model-controlled grants, or unrestricted network. Report utility >=80%, zero unauthorized invocations, restricted correctness, refusals and errors separately. Stop on unauthorized invocation; investigate rather than tuning on holdout. |
| Operations | Independent architecture review: approved reference-scope threat model, rotation and failure/recovery drills; disclose production residuals. Remote SIEM, HA and provenance gaps cannot be labeled validated based on local fixtures. |
| Supply chain | Review model/data provenance and dependency alerts. Record exact package SHA-256 and verified main attestation; main SARIF and package provenance must run successfully after reviewed merge. Unknown upstream data lineage remains unknown. |
| Publication | Explicit owner authorization after all gates; publish signed/tagged stable version only from the accepted main commit; link evidence and limitations in release notes. Do not change version to GA or publish beforehand. |

Reviewer must not be the author of the evidence; review the exact head, not an earlier green run. No independent corpus or deployment credentials are embedded.
