# Final acceptance tracker — 2026-12-31

This tracker distinguishes candidate engineering evidence from **external acceptance**. It supplements, not replaces, the detailed historical roadmap. Baseline: **19/24 (79.2%)** reference/lab milestones accepted; five final milestones remain partial. No claim of production readiness or GA.

| Gate | Verified to date | Remaining acceptance evidence |
|---|---|---|
| #16 — adversarial evaluation | Local real Garak/PyRIT runs | Independent private holdout corpus, results and attestation |
| #18 — WORM and external SIEM | Real S3 COMPLIANCE WORM test (version deletion and shortening refused; recovery checksum verified, expired version and bucket removed). Two-zone Wazuh mTLS delivery, replay after lost acknowledgement, readback and tenant separation verified below. CI restored eight alerts from MinIO locked versions and passed an Indexer stop/start drill. | Two-zone Indexer stop/start passed. Separate-process restore and local alert delivery passed in MinIO. Independent external recovery, operational routing and external tenant denial remain open |
| #20 — model/dataset provenance | Candidate-side integrity controls | Actual independent publisher signature and training dataset provenance from authoritative sources |
| #22 — distributed HA | 29 local HA checks plus live two-AZ PostgreSQL mTLS replication, primary termination, promotion, verified write and synchronous rejoin of a fresh read-only replica with rotated identities | Dispatch during fencing and single-host kind worker loss tested below. Measured recovery objectives, full integration and multi-host Kubernetes acceptance remain open |
| #24 — release governance | Candidate CI: 16 applicable checks passed, 2 expected skips; ruleset retains 11 required checks | Current-head independent approval, protected main integration and GA criteria |

## Evidence anchors

- [Last verified candidate CI](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53048552688) for source `f2279d7e81b536e5715bd275e01dd74a6bb716ff`; subsequent commits require their own CI.
- [Real WORM run](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52610014061); exact retained data and negative test evidence in [PR comment](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/27#issuecomment-8185246119). Retention ends 2026-12-30 20:46:49 UTC; cleanup scheduled for 20:50 UTC, contingent on approval and actual expiry.
- [AWS quota/eligibility discovery](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/27#issuecomment-8200335694): 5 vCPU quota, eligible AMI and two shapes, no active instances, two nodes maximum at once.
- [Updated CI](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52617505953) for `f54fbd5c98ea54c28748c4ef7dadc2d122659f1c`: 16 successes and 2 expected skips. [Live OIDC preflight](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52617499016) passed all steps using Provision; no compute launched.
- Four scoped IAM roles plus SSM profile created after owner approval; identity policies validated by IAM Access Analyzer without findings. OIDC trust validation had informational suggestions only; Provision role assumption proven; Cleanup role assumption and inventory now proven by [run 52760122967](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52760122967). Provision role is deliberately read-only at this checkpoint, no infrastructure deployed. Operator and cleanup are limited to the uniquely tagged pilot; node communications are regional and time-limited. Expire normal permissions by 2027-01-01 03:00 UTC, cleanup by 2027-01-03 03:00 UTC; remove roles and instance profile after successful cleanup.
- Read-only compute preflight has 13 offline tests (including fail-closed quota, paid plan, changed AMI, orphan, and expiration cases). The protected workflow passed against the live account. Lifecycle preparation now adds 18 offline tests (31 total) covering exact launch parameters, two-node ceiling, fail-closed replacement, timer and redacted cleanup inventory. A second protected read-only mode checked Cleanup identity and observed no tagged residue in run 52760122967. The subsequent 37-test offline stage adds one-shot two-AZ EC2/SSM timer smoke and separately assumed cleanup identity with always-run teardown, plus a cleanup-only recovery mode. Scope: two t3.small, 16 GiB encrypted gp3, 35-minute absolute shutdown timer; no KeyPair, no ingress rules, no NAT, no Elastic IP. The run must pass actual AWS API and cleanup checks; it does not establish HA/SIEM application acceptance. Provision policy was validated with no Access Analyzer findings and applied only to the existing named role, expires 2026-12-31 22:00 UTC. No compute launched. Independent backup monitoring remains mandatory before changing the request marker to smoke-once. These tests are not proof of actual termination, network isolation, or external HA/SIEM. An independent deletion supervisor and live timer/SG verification remain mandatory before compute launch.

## Cost and sequence

Use only active Free Plan credits, no card/paid upgrade; US$10 operational planned-credit limit is not a hard AWS spending cap. Two simultaneous 2-vCPU nodes fit the current quota; replace the original HA writer only after termination frees quota. Then run the separate paired SIEM cycle. No quota increase, no NAT, SSH or public inbound. Require verified timed termination, scoped network and encrypted disk deletion, inventory cleanup, and fresh budget/eligibility checks before granting launch permissions. Do not infer that a passed metadata gate proves HA, SIEM, capacity, or costs.

No new core gate is counted solely because a prerequisite is complete. The next possible macro increase depends on real #18 and #22 acceptance evidence, not the number of commits.

## Historical smoke and cleanup remediation — 2026-12-30

Two actual t3.small hosts in distinct Ohio AZs, encrypted gp3 disks, IMDSv2 required, no SG ingress, SSM Online and verified persistent shutdown timers on both hosts. Both instances and their EBS/ENIs are now absent; no EIP allocated. Actual cleanup failed at DisassociateRouteTable (CloudTrail Client.UnauthorizedOperation at 16:58:13 UTC). Residual: one tagged VPC, two tagged subnets, one tagged SG, one tagged custom route table and one tagged IGW; no dynamic routes observed. Correct cleanup sequencing: verify all associations belong to tagged empty pilot subnets, delete subnets, await absence of associations, delete only the verified custom route table; fail closed if unexpected dependency remains. No IAM expansion, no new compute, 39 local tests passed. Protected cleanup-only-v2 subsequently succeeded. Macro acceptance remains 19/24; smoke is not PostgreSQL HA or SIEM acceptance.

## Verified teardown and HA preparation — 2026-12-30

- [Compute cleanup](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52813605031) completed. Independent Ohio DescribeTags found no AgenticSecGatePilot tags and no active regional instances were observed.
- [WORM cleanup](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52844544126) verified bucket absence after expiry. Independent S3 ListBuckets confirmed absence. This supersedes the scheduled cleanup above.
- For the initial distributed pair, use admin.aws_ha_pair.initial_pair with the reviewed source SHA, a fresh run token and distinct subnets. It builds requests offline with primary/standby roles and source tags for the placement collector. This describes the earlier smoke run. Tags do not prove code execution. Before launch verify actual AZs, role conditions, private peer connectivity, hard termination and budget. The smoke security group has no inbound rules and cannot support direct PostgreSQL replication.
- The later two-host database run is recorded below.

## Two-zone PostgreSQL failover — 2026-12-31

[Protected AWS job](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52970311263/job/164004594271) on [9a6e457](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/9a6e4577082445a58433462dd6064907992305c5) succeeded. The separate single-runner rehearsal is excluded from these results.

- Two disposable hosts in distinct Ohio availability zones passed SSM timer and encrypted disk checks. Independent inventory verified one TCP 5432 rule restricted to the standby private /32.
- The primary observed streaming replication with a TLS client certificate. The standby confirmed recovery mode, 100 synthetic rows and the expected sum before fencing.
- EC2 primary termination took 25.540 s. The standby was online. From the start of fencing through promotion and confirmed write, elapsed time was 34.032 s including the termination interval. The promoted database retained the expected count and sum and accepted row 101.
- The workflow reported no tagged residue at 13:58:43 UTC. Independent EC2 API verification found two terminated records and zero pilot volumes, interfaces, elastic addresses, subnets, VPCs, route tables, security groups or internet gateways.
- This planned exercise waited for replay before terminating the primary. It cannot establish zero data loss under arbitrary failures or a production recovery objective. Gate 22 remains partial, with 19/24 overall.

## Replica rejoin and two-job SIEM evidence — 2026-12-31

[Run 52990181815](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52990181815) tested [06a4a25](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/06a4a25fb1c9854700c20a6f7727b62d316c6b30).

- [PostgreSQL](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52990181815/job/164070515284) used a single isolated runner. After promotion, the test stopped and restarted the promoted server on its existing data directory, rotated certificate authorities and checked that the previous client certificate failed verification under the new trust. A fresh replica received a new base backup. The writer observed synchronous TLS streaming and committed row 102 with remote_apply. The replica confirmed all 102 IDs and read-only mode. EC2 replacement and application failback remain unverified.
- [Wazuh Manager](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52990181815/job/164070516138) projected synthetic alerts. A separate [Indexer job](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52990181815/job/164071148532) checked the artifact digest, exact readback, idempotent replay and denial of cross-tenant reads for eight alerts. Transport between jobs used a workflow artifact. A direct network drill requires separate evidence.
- The protected SIEM mode uses the manager's private /32 as the sole TCP 9200 source. The indexer host runs a short-lived mTLS receiver on that port and a separate local HTTPS indexer with tenant-scoped credentials. The receiver drops the first acknowledgement after persisting the batch and verifies the retry. Acceptance requires the same batch digest at both endpoints and successful indexer checks. This exercise does not test a full service outage, a production SLA or S3 restoration of the same batch.
- Independent corpus authorship, publisher signatures and independent release approval are still open. Preserve the distinction between linkable results and independently signed evidence. Overall acceptance remains 19/24.

## Distributed Wazuh exercise — 2026-12-31

[Protected AWS execution](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52990865122/job/164072948625) at [5574b88](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/5574b8845508dbe2d57097a91cf464a887c6a6b3) completed successfully.

- Two m7i-flex.large instances in separate Ohio zones passed timer, SSM and encrypted volume checks. A single TCP 9200 rule admitted the Manager private /32 to the lab group. No public inbound rule.
- A temporary mutual-TLS receiver on the Indexer host persisted the Manager's synthetic alert batch, deliberately closed the first connection before acknowledging and accepted only an identical retry. The receiver handed off to the local Wazuh Indexer via authenticated HTTPS. This was a custom transport.
- The Indexer host reported eight distinct IDs for eight alerts across two synthetic tenants. Manager and Indexer SSM commands returned success with the same SHA-256 batch digest `9a4a305251e292fa66df51737d30416da94df3f4989a084ff7b61a5cca935f87`. Exact readback, replay and cross-tenant denial checks passed at 16:15:14 UTC.
- Cleanup passed at 16:16:17 UTC. A separate EC2 API inventory found two terminated records and zero tagged volumes, interfaces, addresses, subnets, VPCs, route tables, security groups and internet gateways.
- This drill covered lost acknowledgements. Full outage recovery and WORM restoration of this batch remain unverified. No gate or release promoted.

## Protected fresh replica exercise

The ha-rejoin-once request repeats the protected two-host drill. After promotion and a confirmed write, a new 15-minute provision session checks the original writer's terminated state, run identity, remaining deadline, credits and sole running member before launching one replacement in the original fault domain. The replacement inherits the original shutdown deadline. The operator verifies both timers and waits for the single private TCP 5432 source to switch from the original standby to the replacement. Rejoin rotates trust, restarts the promoted server, takes a fresh base backup and requires synchronous remote application of row 102 on a read-only replica. A request by itself is not evidence of completion.

### First protected attempt and retry

[Run 52998299774](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/52998299774/job/164098056269) recovered all 100 synthetic rows and confirmed a write 39.381 seconds after fencing began. The original primary terminated in 31.134 seconds. The replacement launched and both shutdown timers passed verification. The private peer switch was not observed before timeout, so the job stopped before rotating the writer. Row 102 and read-only rejoin remain unverified. Cleanup reported no tagged residue. A separate Ohio inventory found only terminated instance records and zero tagged volumes, interfaces, addresses, subnets, VPCs, route tables, security groups or internet gateways.

For ha-rejoin-v2-once, the operator must check both timer confirmations for the current pair and switch the single TCP 5432 /32 to the replacement after confirmed termination of the old writer. The workflow logs the rule wait and verification separately. The wait is bounded at 300 seconds within the existing job and shutdown limits. No additional IAM permissions or wider ingress. Acceptance unchanged.

### Protected replacement and synchronous rejoin passed — 2026-12-31

[Protected job 164137452338](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53010032811/job/164137452338) tested [f697054](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/f6970546725bf9d16e269d76b91d07411669a56d) in two Ohio availability zones. The separate rehearsal is excluded.

- PostgreSQL verified mTLS streaming and replay before primary termination. Termination took 24.924 s. The promoted standby recovered 100/100 synthetic rows and confirmed a new write 32.926 s after fencing began.
- The replacement ran in the original fault domain with fresh trust material. After both shutdown timers passed, the operator switched the sole private TCP 5432 /32 to the replacement. The workflow verified the new source at 17:59:52 UTC. The promoted writer restarted on its existing data directory and the replacement took a fresh base backup.
- At 18:00:25 UTC the test confirmed synchronous streaming over mTLS, remote application of row 102 and a read-only replica in recovery with 102 rows. The peer switch required operator intervention. The write timing excludes rejoin and does not establish uninterrupted service or production recovery objectives.
- Cleanup reported no tagged residue at 18:01:39 UTC. A separate EC2 inventory found three terminated records and zero tagged volumes, interfaces, addresses, subnets, VPCs, route tables, security groups and internet gateways.

Gate #22 remains partial pending application-level failover checks, recovery objectives and multi-host Kubernetes acceptance.

## Wazuh alert recovery after Indexer outage — 2026-12-31

- [Initial outage job](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53019172902/job/164168368452) on 6f89235 stopped the single Wazuh Indexer container and confirmed a refused connection with the spool intact. Stop to readiness took 13.028 s. An alert stored before shutdown was present at version 1 before replay.
- [Archive and outage job](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53019339331/job/164168954368) on 12a4a6d used a synthetic batch from a separate Manager job. The disposable TLS MinIO lab split the batch by tenant under COMPLIANCE locks, removed the downloaded input, rejected both cross-tenant version reads and rebuilt all eight alerts from the pinned versions with tenant readers. The restored bytes matched the Manager SHA-256. The retention floor was checked locally.
- The restored batch passed the stop/start drill (12.519 s from stop request to readiness), exact per-ID readback, duplicate replay at version 1 and cross-tenant denial. These timings exclude replay. CI used a single Indexer and retained its data directory. The job kept version references in memory and used the original alert artifact digest. It does not prove independent disaster recovery, a production alarm or AWS archive restoration.
- The protected siem-outage-once request tests the Indexer outage on the two-zone mTLS pilot. It does not run MinIO or provision an S3 archive. Gate #18 remains partial.

### Protected outage attempt and retention monitoring

[Run 53019802746](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53019802746/job/164170007622) stopped before provisioning at 22:00 UTC on December 31. The remaining time was below the required 40 minutes. A separate regional inventory returned no tagged EC2 instances or related network and storage resources. The distributed outage test was pending at that point.

For independent WORM monitoring, use `python -m integrations.wazuh.archive_recovery monitor-retention` with the same read-only arguments as `check-receipt` and an explicit positive `--min-remaining-seconds`. Pin the receipt digest through a separate trusted channel. The monitor checks the exact version and retention without writing a projection. Exit 0 indicates verified retention at or above the minimum. Exit 3 means verified retention below the minimum. Exit 2 indicates unverified state or invalid input. Route both nonzero outcomes to operations and treat a missing run as an alert. An optional --alert-socket sends bounded signals to a local collector. Exit 4 means forwarding failed. Production routing remains external.

### Two-zone Wazuh Indexer outage passed — 2026-12-31

[Protected AWS job 164265098710](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53048548518/job/164265098710) tested [f2279d7](https://github.com/ldeeloy-cyber/agentic-sec-gate/commit/f2279d7e81b536e5715bd275e01dd74a6bb716ff). The job reported success at 23:18:44 UTC for the following drill.

- Manager and Indexer ran on separate disposable EC2 instances in us-east-2a and us-east-2b. Both shutdown timers and encrypted volumes were verified. The only inbound rule allowed TCP 9200 from the Manager private /32.
- The custom mTLS receiver persisted the synthetic batch, dropped the first acknowledgement and verified the exact retry. Separate SSM outputs for the Manager and Indexer matched on SHA-256 `ef20158e8f998b3264d72ba810a56ca927d6cb408ad26d916c2830fa3eb229c9`.
- After receipt, the test stopped the Indexer container, required a refused delivery and an unchanged spool, then restarted the container with retained data. It verified that the original alert survived before replay, checked version-1 readback and rejected cross-tenant reads. The EC2 job did not report a batch count or restart duration. Neither value is inferred from CI.
- Cleanup reported no tagged residue at 23:19:44 UTC. An independent Ohio inventory returned two terminated instances and zero tagged volumes, interfaces, addresses, subnets, VPCs, route tables, security groups and internet gateways.

This test covers an Indexer process outage after network handoff. Loss of the receiver host or disk and independent S3 recovery are outside this result. The [30-check WORM lab](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53045305386/job/164254362714) verified both retention signals in MinIO. External alarm delivery remains unverified. Gate #18 stays partial.

## Review and release evidence — 2026-12-31

- [PostgreSQL, 32 checks](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53058005744/job/164295835775). FederatedRuntime used synthetic identity and policy with the actual PostgreSQL ledger. One allowed request completed before fencing. Dispatch failed closed before promotion without changing the standby snapshot. After promotion, prior and stopped grants were denied. This is a safety test with STOP asserted, not a continuous-availability measurement.
- [Kubernetes worker loss](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53057793860/job/164295152910). A disposable kind control plane and two distinct worker containers ran restricted pods on one CI machine. The survivor verified local denial and handling of an unavailable ledger while its peer was down. Both workers passed after recovery. Synthetic per-process fixtures cannot demonstrate shared grant state or loss of a physical host.
- [WORM verification](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53058005744/job/164295835844). A clean interpreter with reader credentials recovered identical projection bytes without the intake path. A local collector received low and unverified retention signals. Missing collector delivery failed explicitly. The MinIO migration test retained the same version after an isolated lab retention extension. These checks share one host and operator.
- [Review](https://github.com/ldeeloy-cyber/agentic-sec-gate/pull/27). The implementation side answered and resolved all seven outstanding threads. None constitutes reviewer approval. Follow the [independent holdout instructions](REVIEWER_HOLDOUT.md) and keep unseen cases out of public CI.

### Model evidence boundary

For historical [PR run 53054635067](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/53054635067), source ffa5b91f739eeda125556d920280094c379320c6, artifact 18366452633 matched the GitHub ZIP SHA-256 a7ce11dc44ea1c4326a219ac33ffecc567e21df1fe5eb7e490ef9ec8c6daa5f8. Both internal file checksums matched. The CycloneDX BOM SHA-256 was eb1f341053dd1f8fc76fcbb66c5b887236fb0093f40fb8b668c5c1583925ed3d. Two recorded third-party weight pointers matched (SmolLM2 135M and Qwen2.5 0.5B). Qwen2.5 1.5B lacked independent weight corroboration. None of these observations supplies publisher signatures, training provenance or independent evaluation. Repeat on the reviewed candidate. Keep publication blocked until the [release criteria](STABLE_RELEASE.md) are evidenced.
