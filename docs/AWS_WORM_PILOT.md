# Owner-approved, bounded native AWS WORM pilot (candidate only)

The 2026-12-29 scope is **one** newly created general-purpose bucket in
us-east-2, two deterministic synthetic object keys (633-byte projected
record and 2-byte unretained positive control), SSE-S3, Block Public Access,
versioning, bucket-owner-enforced ownership, TLS-only bucket policy, no
default retention, and exactly one COMPLIANCE-retained version for 24h.
No customer data, compute, paid-plan upgrade, persistent credential, or
existing bucket adoption. The one synthetic retained version cannot be
deleted or have its retention reduced before expiry.

The previously authenticated Free Plan metadata check does not authorize
resource creation. Every phase rechecks the actual short-lived identity,
active Free Plan, credit threshold and expiry. Owner approval is enforced
by the existing protected GitHub environment; do not bypass it. Four
dedicated IAM roles bind the exact workflow, candidate branch and protected
environment; each S3 allow has an exact bucket or object ARN. The first
three roles' permissions expire at 2026-12-31T00:00:00Z and the cleanup
role's at 2027-01-03T00:00:00Z. Remove roles and inline policies after
verified cleanup. No administrator role or root credential runs the lab.

The candidate workflow has two explicit marker requests:
- `create`: provision, use the actual native archive adapter and local durable
  ledger to store and reverify a version, export/recover its detached receipt,
  and separately verify deletion of the unlocked control, deny deletion and
  retention shortening of the immutable version, and re-read exact bytes.
- `cleanup`: after the observed retention timestamp, verify expected owner,
  region, tag, only expected versions, and expiry; remove exact versions,
  delete the empty bucket, and verify absence. Requires owner approval again.
  If a stage fails, do not blindly rerun creation or delete an unknown bucket.

Logs are redacted and contain no account/bucket/role ARN, object version
identifier, credential, raw SDK exception or balance. Review actual run steps,
UTC retention time, denial and positive-control evidence, and verified
cleanup; neither static IAM checks nor the local fixture prove native AWS
acceptance. The WORM pilot alone does not validate remote SIEM or complete
macro item 18. No new release approval or main ruleset change.

## Resume following first approved execution

Run 52608861902 verified native bucket provisioning and both OIDC roles;
writer failed before confirming retention and did not run the independent
verifier. The likely cause is the adapter's intentional 128 KiB maximum
explicit CA size versus the larger OS bundle. The candidate now creates a
private compact bundle of five OS-distributed ATS WebPKI root certificates,
checking their official SPKI hashes ([ATS repository](https://www.amazontrust.com/repository/)).
TLS peer verification remains enabled. The workflow no longer contains
any provisioning step and accepts only `resume` (writer/verifier) or
`cleanup`; resume first requires the exact existing tagged bucket and
zero versions, aborting if either known object is already present.
Redacted checkpoint/error categories permit safe diagnosis without raw
SDK exceptions. No IAM policy expansion or replacement bucket.
