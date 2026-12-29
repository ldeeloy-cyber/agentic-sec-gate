# Final acceptance tracker — 2026-12-29

This tracker distinguishes candidate engineering evidence from **external acceptance**. It supplements, not replaces, the detailed historical roadmap. Baseline: **19/24 (79.2%)** reference/lab milestones accepted; five final milestones remain partial. No claim of production readiness or GA.

| Gate | Verified to date | Remaining acceptance evidence |
|---|---|---|
| #16 — adversarial evaluation | Local real Garak/PyRIT runs | Independent private holdout corpus, results and attestation |
| #18 — WORM and external SIEM | Real S3 COMPLIANCE WORM test (version deletion and shortening refused; recovery checksum verified) | Retention expiry and cleanup verification; separate-host Wazuh manager/indexer, authenticated ingestion and query, replay/outage checks |
| #20 — model/dataset provenance | Candidate-side integrity controls | Actual independent publisher signature and training dataset provenance from authoritative sources |
| #22 — distributed HA | Same-host guarded PostgreSQL HA lab: 29 checks; real AWS eligibility and quota discovery | Multi-host deployment, replication and fencing/failover/replacement evidence; multi-host Kubernetes acceptance |
| #24 — release governance | Candidate CI: 16 applicable checks passed, 2 expected skips; ruleset retains 11 required checks | Current-head independent approval, protected main integration and GA criteria |

## Evidence anchors

- [Last verified candidate CI](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52610025301) for source `ffdde4087be12a9da36f6e80776c12247a82222f`; subsequent commits require their own CI.
- [Real WORM run](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52610014061); exact retained data and negative test evidence in [PR comment](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/27#issuecomment-8185246119). Retention ends 2026-12-30 20:46:49 UTC; cleanup scheduled for 20:50 UTC, contingent on approval and actual expiry.
- [AWS quota/eligibility discovery](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/27#issuecomment-8200335694): 5 vCPU quota, eligible AMI and two shapes, no active instances, two nodes maximum at once.
- Four scoped IAM roles plus SSM profile created after owner approval; identity policies validated by IAM Access Analyzer without findings. OIDC trust validation had informational suggestions only; actual role assumption still to be proven. Provision role is deliberately read-only at this checkpoint, no infrastructure deployed. Operator and cleanup are limited to the uniquely tagged pilot; node communications are regional and time-limited. Expire normal permissions by 2027-01-01 03:00 UTC, cleanup by 2027-01-03 03:00 UTC; remove roles and instance profile after successful cleanup.
- Read-only compute preflight has 13 offline tests (including fail-closed quota, paid plan, changed AMI, orphan, and expiration cases). The protected workflow must pass against the live account before preparation of a launch is counted.

## Cost and sequence

Use only active Free Plan credits, no card/paid upgrade; US$10 operational planned-credit limit is not a hard AWS spending cap. Two simultaneous 2-vCPU nodes fit the current quota; replace the original HA writer only after termination frees quota. Then run the separate paired SIEM cycle. No quota increase, no NAT, SSH or public inbound. Require verified timed termination, scoped network and encrypted disk deletion, inventory cleanup, and fresh budget/eligibility checks before granting launch permissions. Do not infer that a passed metadata gate proves HA, SIEM, capacity, or costs.

No new core gate is counted solely because a prerequisite is complete. The next possible macro increase depends on real #18 and #22 acceptance evidence, not the number of commits.
