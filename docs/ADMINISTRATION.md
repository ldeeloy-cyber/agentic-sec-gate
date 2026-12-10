# Administrative hardening runbook (owner action)

The connected GitHub capability supports reading branch protection and rulesets, but not mutating repository administration. The proposed ruleset in admin/main-ruleset.json is NOT active. Review it with a maintainer before applying it.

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
