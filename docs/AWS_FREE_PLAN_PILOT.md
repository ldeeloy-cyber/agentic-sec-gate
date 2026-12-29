# AWS Free Plan pilot: cost envelope and go/no-go

This is a **proposed disposable synthetic pilot**, not an AWS deployment,
an account billing guarantee, or acceptance evidence. The candidate remains
draft. Scope: Ohio (us-east-2); no production or customer data. No paid-plan
upgrade, paid-only service, AWS Organizations/Control Tower, Marketplace,
NAT gateway, load balancer, EKS, RDS, GPU, paid support, paid AMI, dedicated
tenancy, custom KMS key, snapshots or extra provisioned gp3 IOPS/throughput.
No public inbound service, database or administrative access. Do not launch
until the operator establishes temporary scoped role, verifies eligibility
and explicitly authorizes the precise disposable resource/retention plan.

## One sequential test cycle (not proof of sizing)

| Line | Maximum planned quantity | On-demand rate (USD) | Estimated USD |
|---|---:|---:|---:|
| HA: t3.small Linux shared, primary/standby/replacement | 6 aggregate instance-hours | 0.0208/hour | 0.12480 |
| SIEM: m7i-flex.large Linux shared, separate manager/indexer candidates | 4 aggregate instance-hours | 0.09576/hour | 0.38304 |
| EBS gp3, baseline; 3x16 + 2x40 GiB, each tracked up to 24h including cleanup | 3072 GiB-hours | 0.08/GB-month / 730h | 0.33666 |
| Optional dedicated public IPv4 for controlled outbound only (no inbound); prefer no dedicated IP where feasible | 10 IP-hours | 0.005/hour | 0.05000 |
| Private cross-AZ transfer | 4 GB total across boundaries | 0.02/GB aggregate both endpoint charges | 0.08000 |
| Internet egress reserve (ignore free allowance for estimation) | 2 GB | 0.09/GB planning allowance | 0.18000 |
| S3 Standard, all object versions | 1 GB-month reserved | 0.023/GB-month | 0.02300 |
| S3 PUT/LIST and GET/other inclusive of retry/cleanup | 1000 Tier1, 2000 Tier2 requests | 0.005/1000; 0.004/10000 | 0.00580 |
| Additional contingency | one cycle | reserve (not price) | 1.00000 |
| **Reservation per cycle**, rounded up | | | **2.19** |

Public AWS Pricing API catalog retrieved 2026-12-29; EC2/EBS/S3 selected
offer effective 2026-12-01, SKUs BQPEB7HYTVEZPKJW, NF94DUQA29AU4W9G,
M6UGCCQ3CDJQAA37, YPGKVRB2EKTVDJDT (initial tier), GJKK9PMSTKPNGZS9,
DJEKB32FV4HNZJZY. See [EC2 pricing](https://aws.amazon.com/ec2/pricing/on-demand/),
[VPC public IPv4 pricing](https://aws.amazon.com/vpc/pricing/),
[AWS cross-AZ pricing explanation](https://aws.amazon.com/blogs/networking-and-content-delivery/optimizing-data-transfer-costs-when-using-aws-network-load-balancer/),
and [S3 pricing](https://aws.amazon.com/s3/pricing/).
Rates/availability must be rechecked before use. This planning estimate
reserves US$4.37 for two full cycles (rounding once at the combined total)
under a US$10 operational credit-consumption limit. It excludes unsupported
unplanned resources; even a budget alert is not a hard spending cap.
Do not authorize a third cycle or substitute a service/instance type
without renewed cost, eligibility, security and resource-plan review.

`python -m admin.aws_lab_budget private-plan.json private-trial-report.json`
checks a private, operator-supplied estimate and current read-only report.
The exact aggregate quantities are defined in `admin/aws_lab_budget.py`.
It must not be used as a billing control, resource authorization, or
attestation: it cannot authenticate the input report or ensure future
charges. The actual plan must account for all resource usage, not reduce
quantity inputs to fit the estimate. The calculator refuses stale quotes,
unlisted quantities, more than two cycles, missing candidate types/two AZs,
inadequate available credit or expiry, and paid/blocked metadata. Re-run the
authenticated preflight before each stage; a stale/local JSON alone is not
authority. Never commit the private files.

## Sequential laboratory gates

1. Verify the exact role (short-lived, least privilege), Free Plan ACTIVE,
   sufficient credits and expiry, eligible types offered in two standard
   AZs, scoped account and regional quotas, eligible base AMI, gp3, network/
   transfer and S3 feature eligibility. Abort on ambiguity; never fall back
   to root or paid plan. Confirm exact template, tagged resource IDs,
   maximum runtime, timed teardown, access paths, and owner-approved
   short retention before any writes. Budget limits are planned, not
   enforced by AWS; a time-limited supervisor must be operational.
2. **WORM first**: isolated, private S3 bucket with versioning, SSE-S3,
   public-access block, TLS-only, scoped put/read and a separately scoped
   deletion attempt. Use tiny synthetic data (including all versions),
   validate exact checksum, version and retention readback, prove version
   deletion/shortening refusal. Explicit bounded compliance retention
   requires operator approval; cannot be shortened even by root.
   Native writes require exactly one explicit `--days` value. Use the
   approved duration and keep the same profile for verification and recovery.
   Stop if the pending deadline exceeds the configured window.
   Retain only until approved time; inventory retained versions and
   schedule cleanup after expiry. Do not delete an existing bucket.
   [Object Lock semantics](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html).
3. **HA**: t3.small standard CPU-credit mode (no Unlimited surplus),
   staged primary and standby in distinct standard AZs, same pinned
   Postgres image, private networking and scoped mTLS. Validate actual
   placement with `admin/aws_ha_metadata.py`, independently observe the
   network and database endpoints and verify fencing; exercise concurrent
   one-use grants, kill/rate propagation, loss of primary, promotion,
   replication/rejoin and fresh replacement identity. Terminate only
   tagged lab resources and confirm no disks or addresses remain. No
   inference of capacity or adequate performance from type metadata.
4. **Remote SIEM**: two separate hosts, pinned Wazuh manager and indexer
   candidates; no dashboard or production claim. Test actual synthetic
   mTLS ingestion, tenant-scoped index roles and authenticated query,
   replay/conflict denial and outage/recovery; correlate with immutable
   copy. The candidate shape has only 2 vCPU/8 GiB per host: check real
   upstream sizing, memory/disk/CPU and boot requirements. If this is
   insufficient, stop and re-evaluate an eligible plan. Never silently
   substitute a simulated receipt or reduce acceptance criteria.
5. Capture timestamped redacted evidence and exact source SHA. Verify
   termination, volumes/addresses and bucket contents, confirm plan and
   usage, revisit retained objects after expiry. Do not publish private
   infrastructure identifiers, credentials or billing/account details.
   Report unknown/billing lag as unknown, never zero-cost proof. An
   infrastructure pilot alone cannot close independent holdout, supplier
   signature/training provenance, or protected-main independent approval.
