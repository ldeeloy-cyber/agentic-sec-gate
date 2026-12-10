# RC3 local validation and release gates

## Evidence

Tested commit 376cca019c070a25c779b6999bedec6cd634ea27 with Python 3.13.5 on a disposable Linux container. Recovered RC2 wheel from GitHub Actions artifact 16363283262, verified its published SHA-256, extracted the existing runtime modules and compared Git blob hashes to repository. Copied the four RC3 service/client/test files and verified their Git blob hashes exactly against that commit. All 15 test_runtime_service.py methods passed. tests/runtime_os_integration.py passed using five real distinct Linux UIDs (gateway, agent, reviewer, operator, other tenant). Ten scenario groups: allow, scope, spoofed identity, role, tenant, approval, reviewer only, replay, filesystem ACL, persistent stop. No real secrets, model calls, external services or transactions. Historical RC2 112 tests/94% coverage are not RC3 measurements.

## Three review passes

1. Functional: local new tests and real multi-UID integration passed. Client verifies service UID. Approval arguments are bound, replay denied and persistent stop survives restart. Full four-version GitHub matrix and package/coverage are not run for RC3.
2. Security: root-owned policy, non-root gateway, kernel identity, role and tenant checks, strict schemas, bounded frames, per-role/per-UID connection limits, journal capacity reservation, failure and restart reconciliation. Shared host/root compromise, arbitrary local sockets, live handlers, durable distributed authorization, external audit and real backend identity remain outside this boundary. Unit-level service identity and journal corruption tests passed; no load benchmark or independent adversarial audit.
3. Operations: main ruleset 29190039 active, PR #9 merged. RC3 draft PR #18. GitHub did not return any new branch workflow runs; Actions screenshot showed disabled. Admin must re-enable restricted actions and verify actual run results. Systemd templates must be tested on dedicated VM, package installed from verified source, main-only SARIF and attestation checked. Do not merge or release on local tests alone.

## Acceptance sequence

- Re-enable selected Actions; verify four tests, runtime-boundary, package, security-gate and trusted-blob-scan for latest PR.
- Confirm each check's expected source, no bypass, independent reviewer and protected workflow/policy authority.
- Review Apache-2.0 rights/third-party notices and PR; merge only with all gates passed.
- Validate main SARIF and attestation, install verified wheel in dedicated VM, run systemd isolation and operational recovery tests.
- Complete actual corporate integration, egress and identity federation, distributed idempotency and audit, real adversarial LLM benchmark, JS/TS semantic and complete BOM work before production release. A local reference deployment is not a production certification.
