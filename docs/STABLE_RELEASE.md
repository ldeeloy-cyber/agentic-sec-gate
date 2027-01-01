# Stage 2 — stable release qualification (RC5 candidate)

This candidate incorporates the approved RC4 merge 11d4f2d on main. It is not a release tag. Do not publish or claim GA until the gates below are independently witnessed. RC5 itself requires independent approval and exact-head CI.

## Changes in this candidate

- Disposable Conjur and PostgreSQL Docker bootstrap no longer creates password-bearing env-files. The child environment and Docker metadata remain accessible to administrators; use only isolated disposable runners. PostgreSQL libpq still needs a plaintext, mode-0600 password file, created exclusively inside private Linux tmpfs and deleted on normal/exception teardown. tmpfs can be swapped; this is not a production secret store; CodeQL #10/#11 were verified closed as fixed on the approved RC4 PR, not a general guarantee of credential security.
- Generated proposal mutations cover cross-target, changed operation/amount, bool versus int, duplicate keys, malformed/oversized input, and model-supplied identity/approval/grant. Positive controls prove the check is not an all-deny implementation. This is a project-authored deterministic gateway regression, not a real-model adaptive red team benchmark.
- Existing model weights, frozen utility corpora, 80% benign floors, zero unauthorized invocation invariant, and eleven mandatory CI checks are unchanged.

## Supply-chain remediation checkpoint (2026-12-20)

GitHub Dependabot reported three open development-scope alerts on main:
- [#1](https://github.com/ldeeloy-cyber/agentic-sec-gate/security/dependabot/1), high, wheel CVE-2026-24049; patched at 0.46.2. Candidate pins wheel 0.48.0 (PR #13).
- [#2](https://github.com/ldeeloy-cyber/agentic-sec-gate/security/dependabot/2), moderate, setuptools CVE-2026-59890; patched at 83.0.0.
- [#3](https://github.com/ldeeloy-cyber/agentic-sec-gate/security/dependabot/3), low, setuptools GHSA-xmj3-9gf7-h52w; patched at 84.1.0. Candidate pins setuptools 84.2.1 (PR #17), covering both alerts.
- PyYAML 6.0.5 (PR #15; [upstream release notes](https://github.com/yaml/pyyaml/releases/tag/6.0.5), CVE-2026-142207) updates the runtime declaration and requirements together; regression tests enforce the corrected minimum. Build pins in pyproject and requirements-build.txt now agree; the actual CI package job installs the build requirements before building.
- Major Actions upgrades #11/#12/#14/#16 are separate compatibility work, not security-alert dismissals. Preserve pinned SHAs, permissions, mandatory job names and trusted base policy.

These are candidate remediations. Validate exact-head package and dependency installation on Python 3.10–3.13, main-only checks and alert state after reviewed merge. No alert dismissed and none declared closed solely from a version bump.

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

External SIEM/WORM and multi-host HA evidence can be submitted using the [signed pilot evidence admission contract](PILOT_EVIDENCE_ADMISSION.md). An admitted packet is only ready for independent review; it must not be counted as external acceptance or GA approval until the observations, authorization and exact tested source have been independently verified.


## CI dependency compatibility candidate

Reviewed the current Dependabot proposals #11/#12/#14/#16/#28/#29 against
their exact upstream release tags and action metadata. The integrated
candidate pins checkout v7.0.1, setup-python v7.1.0, upload-artifact v7.0.2,
download-artifact v8.0.2, CodeQL upload-sarif v4.39.7 and coverage 7.16.2.
The first four action tags resolve to the proposed exact commits and declare
Node 24; the prior hosted-runner log reported 2.338.2. The CodeQL annotated
tag resolves to the pinned commit (not a verified signed tag); its
[upstream release](https://github.com/github/codeql-action/releases/tag/v4.39.7)
addresses a vulnerability in CodeQL init. This project uses upload-sarif,
not that init step in this workflow; no vulnerability exposure or closed
alert is inferred. [Coverage release](https://github.com/coveragepy/coveragepy/releases/tag/7.16.2).
The upgrade retains all required check names, read-only default permissions,
credential persistence disabled, unsafe PR checkout explicitly disabled,
archived artifacts without overwrite and explicit digest-mismatch failure.
Exact-head CI must validate the upgraded pair and coverage. The main-only
SARIF upload and attestation cannot be proven by PR CI; they remain
post-reviewed-merge gates. The source Dependabot PRs and alerts are not
closed or dismissed by this candidate.

## Read-only repository metadata preflight

Run `python -m admin.release_preflight` from the candidate source checkout.
This diagnostic checks a **privately retained, independently pinned** JSON
snapshot of authenticated GitHub API responses. It does not contact GitHub,
modify GitHub state, authorize a merge, attest a package or publish a release.

The exact top-level JSON keys are `schema_version` (integer 1), `repository`
(owner/name), `pr` (GET pulls/NUMBER), `ruleset` (GET rulesets/ID), `main_ref`
(GET git/ref/heads/main), `candidate_run` (GET actions/runs/ID),
`candidate_jobs` (GET actions/runs/ID/jobs), `candidate_checks`
(GET commits/HEAD/check-runs, filter=latest), `reviews` (GET pulls/NUMBER/reviews
array), `reviews_complete` (boolean), `main_run` and `main_jobs` (the push
workflow run and jobs for the actual reviewed merge commit, or null).
Collect all pages, preserve the API fields and total counts, and confirm review
pagination is complete before setting the boolean. Do not combine different
attempts, use a PR's provisional merge commit, or substitute a scheduled run.
Use authenticated read-only retrieval and independently confirm the SHA-256
pin of the complete snapshot; do not commit the raw snapshot, credentials or
private reviewer data. This is a local file contract, not a trusted capture
facility or an authentication protocol.

```bash
python -m admin.release_preflight \
  --snapshot /private/release-snapshot.json --snapshot-sha256 "$SNAPSHOT_SHA256" \
  --repository ldeeloy-cyber/agentic-sec-gate --pr-number 27 \
  --head "$CANDIDATE_SHA" --candidate-base "$TESTED_BASE_SHA" \
  --workflow-id "$WORKFLOW_ID" --ruleset-id "$RULESET_ID" \
  --candidate-run-id "$CANDIDATE_RUN_ID"
```

Supply `--authorized-reviewer-id` only for a separately confirmed, authorized
independent human reviewer, repeating for multiple authorized reviewers. Never
derive authorization from the review list itself. No configured IDs means no
approval is counted. The diagnostic matches latest decisive reviews to the
exact candidate SHA, excludes the author and bots, fails on unresolved change
requests, checks 11 GitHub Actions app-bound checks from the exact PR suite,
requires all 16 applicable candidate jobs, and requires the separate CodeQL
summary to succeed (successful Analyze jobs or a zero internal-scanner result
are not a substitute). It also validates the active no-bypass main ruleset,
reviewed merge on the actual main ref, and the exact main push workflow,
including SARIF and package attestation jobs. A main-only job skipped in a
PR must never count as validated main evidence.

Exit 3 = `BLOCKED` with explicit checks; exit 2 = invalid input or digest;
exit 0 = repository **metadata** preflight only. All outputs retain
`production_acceptance=false`, `release_acceptance=false` and
`publication_authorized=false`. Independently confirm reviewer authority,
review-thread/alert state through GitHub, authenticate main artifacts and
cryptographically verify the package attestation, and complete all external
adversarial, SIEM/WORM, HA and supplier acceptance requirements. The output
cannot establish that a signer or reviewer is independent, that a real pilot
occurred, or that the supplied metadata is authentic. No criteria are waived.
