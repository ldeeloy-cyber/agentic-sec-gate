# Validation protocol

Evidence is reproducible from the CI run linked to an exact commit, not from this document alone.

1. Functional: Python 3.10, 3.11, 3.12 and 3.13 unit/integration tests; smoke corpus; generated framework matrix; build-time and runtime labs; wheel install outside checkout.
2. Security: test malformed inputs, symlink/PR boundaries, policy bypass, content-bound exceptions, role/tenant authorization, approval expiry/replay, kill switch, rate limits, failed validators, report redaction and mocked metadata adapters. Read THREAT_MODEL.md and document any unresolved finding.
3. Operations: verify branch heads, CI logs, downloadable artifacts, build hashes, actual branch rules, admin settings, and main-only publishing/attestation. Confirm the main branch is protected before claiming merge enforcement. No live external integrations are validated.

Historical evidence: commit 8c2c6ae9998d4d01e2dde8b03c1ab53262693312, https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/48464136043: 83 unittest methods in each configured Python version, 384 generated framework fixtures (192 true positives and 192 true negatives), no observed false positives/negatives in that correlated corpus, and a successful installed wheel smoke test. These counts do not establish representative production detection accuracy. Final candidate run must be verified separately.
