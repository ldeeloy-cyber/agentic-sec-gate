# Administrative hardening runbook (owner action)

The connected GitHub capability supports reading branch protection and rulesets, but not mutating repository administration. The template in admin/main-ruleset.json is illustrative; the actual ruleset 29190039 is active. Review it with a maintainer before applying it.

1. Review the bootstrap pull request and all sensitive policy/workflow changes independently. Do not claim the trusted gate is enforced while the base branch lacks trusted_scan.py.
2. Once the trusted gate exists on main, open a test PR and verify the exact check names and their source GitHub App. Require these checks (bind them to GitHub Actions where supported). Never require a check until it actually reports on PRs.
3. In Settings > Rules > Rulesets, create an active main branch ruleset: prevent deletion and force push, require pull requests, resolved threads and strict status checks; do not grant broad bypass. The JSON template is illustrative and should be validated against the live checks. Optional command after review: gh api --method POST repos/ldeeloy-cyber/agentic-sec-gate/rulesets --input admin/main-ruleset.json. This is a real administrative write; use an authorized admin identity and verify afterward. Do not create duplicate rulesets.
4. Add a second independent maintainer before requiring one approval/code-owner review (a single owner cannot approve their own PR). CODEOWNERS requests review but does not enforce it by itself.
5. Settings > Actions > General: read-only default workflow permissions; disallow Actions creating/approving PRs unless a dedicated, reviewed automation needs it. Restrict allowed actions and require pinned SHAs where supported. Review fork PR approval and secrets policies. Do not enable pull_request_target merely to run untrusted code.
6. Enable secret scanning, push protection, Dependabot alerts/security updates and private vulnerability reporting where available. Confirm actual feature status. Require MFA on owner account; rotate and restrict any automation credentials.
7. Keep policy, exception records and scanner changes under independent review. The trusted-blob job reads candidate blobs with base policy and never runs candidate source, but its workflow is itself defined in a PR-controlled branch; protect it independently or use an organization-required workflow/external CI. A job name is not proof of independent enforcement.
8. Verify main protection and ruleset rules, simulate a failing PR and verify merge is unavailable. Test recovery procedures and document the independent reviewer.

References: https://docs.github.com/en/rest/repos/rules and https://docs.github.com/en/actions/reference/security/secure-use.

The template assumes a solo maintainer initially; it deliberately requires zero approvals to avoid owner lockout. Upgrade to one independent approval once another maintainer exists. License selection remains an owner decision; public visibility alone does not grant an open-source license.

Exceptions require an exact rule, relative path, line, SHA-256 of the entire approved file, ticket, approving identity, rationale and expiry. The trusted policy source must be independently protected; metadata fields are not cryptographic reviewer attestations. Changing the file invalidates the exception.

## RC3 owner follow-up (2026-12-10)

Live main rule 29190039 is active and main is protected. All six required checks (Python 3.10–3.13, package, security-gate) now have GitHub Actions integration ID 15368. No bypass actors, required PR and conversation resolution, strict up-to-date checks, no independent approval yet. PR #9 was merged. Do not disable protection.

The Actions screenshot showed Disable actions. Select restricted actions and allow exactly the pinned references used in the workflow (listed below), save, then verify runs for PR #18. Require full-length commit SHA after inspecting all active workflows. Change fork approval to all external contributors; keep read-only default permissions and do not let Actions approve PRs. In Rulesets edit the existing rule, not a duplicate. The tests (3.10) source binding is confirmed. Add runtime-boundary after its first green run, and trusted-blob-scan after a real PR run. The integrations/trusted-policy-base.yml template is for an independently controlled organization-required workflow or external CI, not an active repository workflow. Do not unblock pull_request_target: GitHub's public-repository default prohibition took effect 2026-12-02. Validate positive/negative fixtures, exact check source and permissions before making a new check mandatory. Same-repo check names alone do not guarantee independent authority.

Allowed Actions references:

- actions/checkout@11d5960a326750d5838078e36cf38b85af677262
- actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
- actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
- actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
- github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3
- actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6

Owner authorized Apache-2.0; LICENSE is included in RC3. Verify Advanced Security settings in the actual page and invite a named independent reviewer before requiring approvals. Keep release candidate draft until actual runtime-boundary, tests, package, security-gate and trusted scan succeed. No bypass to force green CI.

The package job now runs even if upstream tests fail and explicitly fails unless both the Python matrix and runtime-boundary job succeeded. This makes the already-required package check fail closed rather than relying on a skipped dependent job. Still add runtime-boundary itself as a required check once it has run successfully.

## Follow-up validation: 2026-12-10

After reopening draft PR #18, workflow run 48580553563 returned startup_failure and zero jobs. This confirms a trigger was received, not that any test ran. Open the run summary and inspect the exact annotation. Check Settings > Actions > General for the allowlist, using owner/repository@SHA for action repositories (for the upload-sarif subaction, allow github/codeql-action@819595899d1cfe1cc8699600736abce75d59edb3); retain full SHA pinning. Check Actions > Policies for permitted pull_request, push, workflow_dispatch and scheduled event as applicable and owner actor. Do not enable pull_request_target or broad bypass. The connector cannot read these permission or security settings. Package now also requires trusted-blob-scan success on pull_request; a skipped trusted check is not accepted on a PR. This remains dependent on independent workflow protection.
