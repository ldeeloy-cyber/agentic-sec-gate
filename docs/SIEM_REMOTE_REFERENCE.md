# P2.2 — Authenticated SIEM intake reference

The existing Wazuh manager lab uses genuine stopped Runtime Guard journal decisions, Wazuh rule decoding and local logcollector alerts. This extension runs a **separate loopback TLS receiver process**, writes a transactionally committed local SQLite intake ledger, and projects those committed synthetic records into the actual pinned Wazuh manager's read-only localfile input. It does not deploy a remote corporate Wazuh manager or indexer.

## Authentication, integrity and recovery

- The receiver verifies client certificates with the configured CA bundle (TLS 1.2+), and additionally requires an exact SHA-256 pin of the authenticated leaf's DER bytes. A trusted operator maps each pin to a tenant and exporter. A certificate issued by the CA but absent from the pin inventory is denied. Never trust a caller header, event service field, tenant field or certificate common name as an authorization grant.
- The sender reads only normalized RESULT fields from the existing stopped, locked, validated audit snapshot. The receiver independently bounds and validates the entire batch: 1–500 events, at most 512 KiB, strict field and type allowlists and unique IDs. A caller-supplied tenant or extra field is rejected.
- Correlation IDs and principal labels are hashed with tenant and exporter scope. Equal original IDs or principal labels from different tenants/exporters cannot correlate as one identity. The projected names are pseudonyms, not anonymous data.
- SQLite commits each batch atomically with FULL synchronous mode. Exact retries count as duplicates; an existing ID with changed content rejects the entire batch; a commit acknowledgment binds the request SHA-256 and counters. Storage is capped at 20,000 records; exceeding the cap fails closed. No deletion, compaction or overwrite is performed automatically.
- Receiver restart reopens the protected ledger and retains deduplication. Delivery to Wazuh is a **separate** operation: do not assume an intake commit proves Wazuh delivered, indexed or retained an alert.

## Disposable Linux operator setup

Use a private owner-only directory (0700) with no symlink components. Provide existing authorized test certificates, private keys and validated inventory; never commit them. The pin file is a trusted operator configuration, not a remote request field. Example structure:

```json
{
  "schema_version": 1,
  "exporters": [
    {
      "fingerprint": "REPLACE_WITH_64_LOWERCASE_HEX_SHA256_OF_LEAF_DER",
      "tenant": "alpha",
      "exporter": "workload"
    }
  ]
}
```

Derive the pin only after confirming certificate identity out of band:

```sh
openssl x509 -in client.pem -outform DER | sha256sum
mkdir -m 700 receiver-state
chmod 600 trusted-exporters.json
python -m integrations.wazuh.remote_ingest serve \
  --state receiver-state --trust trusted-exporters.json \
  --cert server.pem --key server.key --client-ca exporter-ca.pem --port 9443
```

The reference server binds only to 127.0.0.1. It is not a production Internet-facing gateway: it has a bounded serial request handler and per-socket timeout, not production rate limiting or HA. Use exact test origins and a server certificate that matches the endpoint. On a separate local process:

```sh
python -m integrations.wazuh.remote_ingest send \
  --snapshot /private/stopped/audit.jsonl --endpoint https://127.0.0.1:9443 \
  --ca server-ca.pem --cert client.pem --key client.key
```

An acknowledgment with COMMITTED proves only the reference ledger transaction. On timeout, reconcile/retry the same unchanged events; intake retries are safe for identical IDs/content. A conflict or storage budget failure needs operator investigation. To rotate the certificate, stop the reference receiver and update the independently managed inventory; retain the same trusted tenant/exporter assignment to preserve replay identity. A certificate issued by a trusted CA but not present in the inventory is rejected.

An authorized local operator may export one tenant's JSONL to a new private file; no HTTP read API exists:

```sh
python -m integrations.wazuh.remote_ingest export \
  --state receiver-state --tenant alpha --output /private/alpha-events.jsonl
```

The operator controls physical tenancy and the filesystem. Export is a bounded full snapshot, not an incremental delivery acknowledgment; importing it twice may re-trigger downstream Wazuh rules. Do not expose disk, commit the exports, or claim exactly-once Wazuh delivery. A separate trusted local collector can consume the projected JSON; Wazuh's correlation key is the scoped principal, not the raw source principal. Align site rule IDs and tenant indexing/access policies before a pilot.

## Acceptance and remaining gates

Unit tests exercise malformed inputs, idempotent retries, batch rollback, cross-exporter/tenant ID isolation, storage bounds and private state paths. The real lab starts an independently executing TLS receiver, sends the actual synthetic Runtime Guard results, tests CA and pin denial, authenticated acceptance, unexpected tenant rejection at the receiver, duplicate and changed replay, read API denial, process restart and persisted events. It then appends only the committed projections to the pinned Wazuh manager's localfile and checks real denial, stop, correlation, tenant metadata preservation, no cross-tenant correlation and no ALLOW alert. Exact-head CI is required for container evidence.

Remaining: separate authorized hosts and network segmentation with end-to-end certificate verification, certificate expiry/rotation drill, managed exporter identity, resilient encrypted spool, per-tenant indexer access, receiver outage/backup and retention objectives, authenticated indexer delivery/reconciliation, index search, remote alert routing, immutable audit and multi-node failover. The bounded reference ledger is not an immutable SIEM, a production security certificate or a substitute for independent review.

### Journal interoperability

The receiver and sender preflight accept the stopped journal principal contract (1–128 ASCII characters, leading alphanumeric, followed by alphanumeric, underscore, dot, colon or hyphen). The independently certificate-bound tenant and exporter labels retain their stricter 1–64 character grammar without colons. Scoped principal digests remain the only principal values written to intake storage. Regression coverage exercises normalized stopped records over real mTLS with colon and 65/128-character identifiers, rejects invalid/over-budget principals and verifies that the tenant/exporter grammar has not changed. Qualification belongs to the exact integrated candidate run.


## Incremental downstream-copy reconciliation (reference)

The source-tree operator CLI has a durable delivery ledger in the same private
SQLite state database. One pending batch per tenant/exporter scope is selected
in committed sequence order (1–500 events, at most 512 KiB). Sequence numbers
are internal database positions; gaps caused by other scopes are expected.
The batch manifest contains scope, first/last sequence, count, SHA-256 of
canonical JSONL, and a SHA-256 identity binding those fields. Existing pending
batches are never replaced by a new limit or newer intake records.

On a separate trusted operator process, create **distinct private** directories
and stage the next batch:

```sh
mkdir -m 700 private-spool private-downstream
python -m integrations.wazuh.delivery stage \
  --state receiver-state --tenant alpha --exporter workload \
  --output private-spool --limit 100
```

The CLI returns the manifest and filename (or UP_TO_DATE). Pending metadata is
committed before publishing a complete 0600 JSONL file by fsync and atomic
no-replace link. A process or filesystem failure leaves the same pending batch
available for retry. Existing mismatching files are refused, never replaced;
investigate the file and use a clean trusted spool directory. A hard crash
may leave a private .pending-* temporary file; an operator may remove orphan
temporary files only after stopping all delivery writers. Do not remove any
ledger rows or committed data.

Transfer the generated JSONL through an independently authorized mechanism,
obtain the actual downstream copy from that mechanism, and verify it:

```sh
python -m integrations.wazuh.delivery reconcile \
  --state receiver-state --tenant alpha --exporter workload \
  --batch-id BATCH_ID_FROM_STAGE \
  --downstream-copy private-downstream/BATCH_ID_FROM_STAGE.jsonl
```

COPY_VERIFIED means the supplied private regular file exactly matches the
committed scoped projections and pending manifest, including order and every
byte. A missing, partial, tampered, wrong-scope or unknown copy does not advance
the cursor. Confirmation is transactional and repeatable after a lost reply.
Only then can stage select the next batch. The ledger does not delete or
compact intake or delivery history; its bounded capacity fails closed.
Both directories and the SQLite database are trusted operator-owned state.
Do not supply attacker-controlled paths or files, run parallel untrusted
writers, or use a copy of the sender's own spool as evidence of remote delivery.

The lab restarts the CLI for each operation, exercises unavailable and partial
copies, scope denial, repeat confirmation, incremental continuation and exact
partition reconstruction, then feeds the verified synthetic projections to
the actual pinned Wazuh localfile. Localfile alert observations are separate
from full receipt: ALLOW events deliberately generate no alert.

This is **local offline reconciliation evidence**, not authenticated remote
indexer acknowledgment, crash-proof multi-host delivery, exactly-once Wazuh
processing, an encrypted spool, WORM retention or production authorization.
A real pilot must supply independent authenticated per-event index receipts,
transport encryption, access control, capacity/retention policy, backup and
restore, and immutable external retention before remote SIEM acceptance.

## P2.2 authenticated Wazuh Indexer delivery candidate

A separate source-tree operator adapter, `integrations.wazuh.indexer_delivery`,
uses a configured HTTPS origin with an explicit port, a private credential
file and a trusted CA. It refuses redirects and proxies and verifies TLS
hostname and CA. Index names are deterministic per tenant
(`agentic-events-` plus SHA-256 of the tenant label); an independent indexer
administrator must pre-create them and bind a distinct least-privilege service
account to the exact index. Never use shared admin credentials for delivery.

The target-bound SQLite ledger is separate from the offline-copy ledger:
a local COPY_VERIFIED acknowledgment cannot advance the index cursor. The
pending batch and projection digests are persisted before network I/O; retry
reuses the same event IDs and ordered batch, even if the requested limit
changes. The default deadline is 120 seconds. If a pending batch repeatedly
exceeds that budget, rerun the same target and exporter with
`--batch-seconds 180` (integer range 120–1800); increasing the deadline
does not change the stored manifest, skip read-back, or authorize extra
events. Smaller `--limit` values apply only to new batches. The destination identity includes configured origin, CA digest and
tenant index; a changed identity starts a distinct cursor, which may replay
already indexed events safely. `PUT /{index}/_create/{id}` is create-only;
a 409 is accepted only for a version conflict and only if authenticated GET
returns exact index, ID, version 1 and canonical projected body. Each
verified document contributes an observed receipt hash; the cursor advances
only after every event is read back exactly. Wrong credentials, wrong scope,
different content, failed shards, partial failure and unreadable receipts
fail closed. There is no update or delete in the adapter. The local receipt
hash is not an indexer signature, WORM record or proof of future durability.

Example with a private credential file (mode 0600 under operator-owned 0700
directory) containing only username and password, provisioned by the site's
secret-management process rather than shell history:

```sh
python -m integrations.wazuh.indexer_delivery --state receiver-state \
  --endpoint https://indexer.example.invalid:9200 --tenant alpha \
  --exporter workload --ca /private/indexer-ca.pem \
  --credential-file /private/alpha-credential.json --limit 50
```

The separate Linux candidate job pulls the published Wazuh Indexer 4.14.11
linux/amd64 manifest digest
`sha256:01f74fed56fd167207da51ec54ae32d1b329e55730fd8310e91fc21ae87aa396`
([Docker Hub manifest](https://hub.docker.com/layers/wazuh/wazuh-indexer/4.14.11/images/sha256-01f74fed56fd167207da51ec54ae32d1b329e55730fd8310e91fc21ae87aa396)).
It configures ephemeral TLS and two scoped accounts, loopback-published HTTPS,
strict pre-created custom indexes, create/duplicate/read-back, separate
tenant search, cross-index read/write and deletion denial, invalid CA and
credentials, restart and pending recovery. It is a **candidate acceptance
test** until exact-head CI passes. Package requires its success and the
showcase verifies the exact evidence set. Local unit tests cover the ledger
and response contract with synthetic results; no live indexer was executed
in the local sandbox.

The adapter sends raw normalized projections to custom indexes, not the
Wazuh manager's correlated alert stream. Production separate-host operation,
encrypted spool/backup, indexer role administration and credential rotation,
alerts correlation and routing across hosts, retention/immutability and
multi-node HA remain open. A role allowing indexing can permit document
updates outside this adapter; create-only client behavior is not a server
immutability policy. Official context:
[OpenSearch create-only API](https://docs.opensearch.org/latest/api-reference/document-apis/index-document/)
and [Wazuh Indexer security](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/security.html).

### Exact bounded indexer checkpoint and next negative controls

Head `2b80b6ad6e6e9c0e37a3c772ce72c684a5877532` passed the
[real Wazuh Indexer job](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51666196736/job/159707157402)
with all 15 defined checks. The scoped role includes the internal
`indices:data/write/bulk*` cluster and exact-index action needed by the
index engine for single-document creation; it does not grant broad
`write`, tenant wildcards, or explicit deletion. The next revision adds
four real checks: bulk deletion denial, bulk cross-tenant create denial,
pre-existing changed-source rejection, and pending cursor preservation
without overwriting that document. They are required in the exact-head
showcase along with the original 15; fresh CI is required.

## Version-pinned Object Lock archive (candidate)

A separate WORM cursor archives only the committed, pseudonymous projection
already in the intake state, rather than upstream prompts, credentials or raw
model responses. The canonical object includes the scope-bound manifest and
events; the pending batch and requested retention timestamp are persisted
before any network call. Configure a distinct locked, versioned bucket per
tenant (`agentic-archive-<first 32 hex chars of SHA-256(tenant)>`), the HTTPS
origin including port, the trusted endpoint CA, and a private credential file
(JSON `access_key` and `secret_key`, mode 0600 under a private directory).

Install the isolated SDK using the hash-locked `integrations/wazuh/archive-linux.lock`.
From the checkout, execute:

```sh
python -m integrations.wazuh.archive_delivery --state /path/to/private/intake \
  --endpoint https://archive.example:443 --tenant tenant-a --exporter worker \
  --ca /path/to/ca.pem --credential-file /path/to/private/archive.json --days 30
```

Use the same flags plus `--verify-batch <batch-id>` to re-verify the exact
stored object version independently of the latest key. The write uses a
conditional create, explicit COMPLIANCE retention and checks exact bytes,
SHA-256 metadata, version ID, and retention before a durable receipt advances
the cursor. A failed or ambiguous write retains the same pending batch; a
conflicting unverified object, expired pending request, or missing/shortened
retention is a fail-closed condition requiring operator investigation. Authorized
retention extension does not change the receipt identity. No automated delete,
retention reduction, bucket administration, or cross-tenant permissions are
needed by the delivery process. A changed retention profile is a new target
cursor but currently shares deterministic object keys in the same bucket.
Do not retry a new profile over existing shorter-locked keys or change
`--limit` to bypass a pending manifest. Keep the original profile and receipt
pins for re-verification until its pending work is resolved. For a new
retention policy, use a separately approved new bucket/target (same tenant,
distinct least-privilege credentials and target identity), preserve the old
bucket and its receipts, and verify the new immutable projection before
cutover; no automatic overwrite, retention shortening, or deletion. For an explicitly authorized same-bucket migration to longer retention,
use the following procedure.

1. Pause both writers. Save the original receipt, its independently held digest,
   the pending target, batch bounds and requested expiry. Verify the old version,
   the current key version and payload digest all match. Stop on a delete marker,
   unknown version, conflicting bytes, missing receipt or expired pending request.
2. Have a separate authorized retention administrator extend COMPLIANCE on that
   exact version to at least the pending requested expiry. This is irreversible
   until expiry. Keep the original credentials and profile unchanged and require
   approval for the longer retention and storage cost. No deletion or overwrite.
3. Recheck retention and the current version. Resume the pending target with its
   original settings. Confirm the same version, event count and digest, verify
   the old receipt again, then process remaining events. Repeat the review for
   each collision. Keep the old profile for historical verification. If extension
   is unsuitable, use a new approved target. Changing the batch limit cannot
   repair an existing pending manifest.

For a read-only check, run the archive recovery module with
`monitor-retention --min-remaining-seconds N --alert-socket /run/collector/alerts.sock`
and the pinned receipt, endpoint and reader options used by check-receipt.
Use a trusted local Unix datagram collector in a restricted directory. Exit 0
is healthy and quiet. Exit 3 signals low retention and exit 2 signals
unverified status. Exit 4 means forwarding failed. Monitor missed runs and
all nonzero exits separately. Only status and time counters are sent.
Local delivery does not attest remote paging or operator acknowledgement.
Bucket creation, versioning, Object Lock,
retention policy, TLS and per-tenant storage credentials are operator duties.

The CI lab uses historical checksum-pinned MinIO server/client binaries only
as a disposable single-host synthetic S3 compatibility target, not a supported
production recommendation. The job tests version lock and retention, root
protected-version deletion/reduction denial, latest-key masking and exact
version recovery, TLS, tenant isolation, lost ACK and conflicting bytes.
Until this job and the whole exact-head pipeline pass, these are pending
acceptance tests, not results. This does not establish independent storage
administration, physical immutability, production key custody, legal retention,
availability, alert routing, separately hosted remote transport or recovery.
Object Lock cannot prevent destruction of the underlying infrastructure; retain
a separately governed backup and monitor verification through the retention
period. Do not use the archived vendor release in production.

The real WORM job passed **17/17** on exact candidate head
`82acee408d550c99de9158e72f76723801afefce`
([run 51782198160, job 160083986366](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51782198160/job/160083986366)).
The earlier lab failed at the administrative version deletion assertion;
the corrected test accepts only explicit storage refusal codes and requires
exact protected-version read-back after refusal. The successful run also
validated root retention-reduction denial and read-back after a latest-key
delete marker. This is historical disposable single-host S3 compatibility
evidence, not production qualification.

### Detached receipt recovery and retention monitoring (candidate)

The original receipt is stored in SQLite. While it is intact, the operator
can export a canonical, private detached receipt after **live verification of
the exact locked version**. Save the receipt and the emitted
`receipt_file_sha256` in a separately governed backup/channel. A checksum
stored beside an untrusted receipt does not independently authenticate it;
obtain the expected digest from that trusted channel. Do not log raw
credentials or publish the private projection or receipt.

```sh
python -m integrations.wazuh.archive_recovery export-receipt \
  --state /path/to/private/intake --batch-id BATCH_SHA256 \
  --endpoint https://archive.example:443 --tenant tenant-a --exporter worker \
  --ca /path/to/ca.pem --credential-file /path/to/private/reader.json \
  --days 30 --output /path/to/private/receipts
```

Use the **same** target HTTPS origin, CA, retention profile (`--days`) and
tenant/exporter as the original archive. The recovery identity needs only
`s3:GetObjectVersion`, `s3:GetObjectRetention`, `s3:GetBucketVersioning` and
`s3:GetBucketObjectLockConfiguration` on the target scope, not Put/Delete,
retention changes or bucket admin. Enforce separate read-only credentials
on the object store, not simply in this application.

Periodic checks need no original SQLite or output directory. An alert
threshold in seconds fails closed if the observed remaining retention is
below it (schedule according to your policy, renew backup separately).

```sh
python -m integrations.wazuh.archive_recovery check-receipt \
  --endpoint https://archive.example:443 --tenant tenant-a --exporter worker \
  --ca /path/to/ca.pem --credential-file /path/to/private/reader.json --days 30 \
  --receipt /path/to/private/receipts/RECEIPT_FILE \
  --receipt-sha256 TRUSTED_RECEIPT_SHA256 --min-remaining-seconds 86400
```

To recover, change the command to `recover`, remove the threshold option and
add `--output /path/to/private/recovered`. The receipt pin, strict
scope/manifest identity, exact protected version, object and JSONL hashes,
canonical projection schema and current COMPLIANCE retention must match.
A latest-object delete marker does not select another version. The output
is an atomic, private JSONL copy of the **original normalized projection**,
not a reconstructed intake database or automatically replayed events;
the original global SQLite sequence may contain gaps. No cursor, storage
object, live index, grant or retention is modified. Existing different
output is never replaced. Exit 2 indicates failure; no unverified output
is published. Recovery needs separately retained receipts and a reachable
versioned storage service, not merely a bucket name or latest key.

The extended disposable TLS S3 job adds eight scenarios, including separate
reader permissions, detached monitoring/recovery after the intake directory is
unavailable, trusted receipt pin rejection, output conflicts and retention
threshold. Exact-head CI must pass before reporting real results.

The detached-recovery WORM job passed **25/25** on exact candidate
`cfc7c140cd1a24fdc6a6dfb98e35150ee206bdfe` ([run 51784135793, job 160090214485](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51784135793/job/160090214485)),
including read-only recovery after the local intake directory became
unavailable. This remains single-host historical S3 compatibility evidence.

### Historical WORM supplier signatures (candidate)

The [historical MinIO release Dockerfile](https://github.com/minio/minio/blob/RELEASE.2025-09-07T16-13-09Z/Dockerfile.release)
embeds public key `RWTx5Zr1tiHQLwG9keckT0c45M3AGeHD6IvimQHpyRywVWGbP1aVSGav`
and uses `aead.dev/minisign/cmd/minisign@v0.2.1` for both server and client.
The candidate pins exact GitHub release binary and detached signature
digests, builds the same fixed-version verifier with the public Go module
checksum database enabled, verifies both signatures and rejects a cross-file
signature **before running either historical binary**. The report and
showcase require both signature identities and all three additional checks.
Only successful exact-head CI establishes signature verification against
this historical key. This is not modern key-revocation verification,
reproducible-build attestation, a production recommendation, or a signature
for the Ollama models/evaluator packages. The binaries remain unsupported
historical synthetic-only artifacts.

For real externally administered deployments, collect separate authorized remote control records and measured retention/reconciliation results under the [signed pilot evidence admission contract](PILOT_EVIDENCE_ADMISSION.md#siemworm-controls). Successful offline admission is not an independent pilot sign-off.

## Native AWS S3 pilot profile (candidate, not deployed)

**Migration:** Native AWS delivery now requires one explicit `--days` value.
The Python constructor also requires explicit days for AWS. The compatible
profile retains its 30-day default. Read-only CLI checks remain available.
Use the original duration for existing batches because it binds the target
identity. An expired or overlong pending deadline blocks PUT. Investigate
clock skew and the saved intent before retrying. Never reset a cursor to
work around this check. Existing retention extensions remain readable.

An explicitly selected native AWS profile permits short-lived, externally
provisioned STS credentials rather than persistent access keys. Provide both
`--aws-region` and `--aws-account` (the independently confirmed 12-digit
**bucket owner** account ID). The only permitted native origin is the exact
standard commercial-partition regional endpoint
`https://s3.REGION.amazonaws.com:443`; no S3 website, custom origin, China,
GovCloud, global endpoint, or access-point mode is claimed. Native AWS
origins cannot silently fall back to the historical S3-compatible profile.
The trusted credential file is a private JSON object with exactly
`access_key`, `secret_key`, and `session_token`; obtain all three via an
approved short-lived IAM role session, store only within the approved
operator secret boundary, and renew externally before expiry. The legacy
file mode does not call STS or read ambient credentials; it is not the
credential workflow for the Free Plan pilot. The optional native SDK role
mode below requires actual STS identity confirmation and avoids exporting
a credential file. Neither mode creates roles or provisions buckets.
Incomplete profiles are rejected before creating an S3 client. The
historical two-field compatible-mode contract and target identities remain
unchanged.

A native tenant bucket is named
`agentic-archive-ACCOUNT-<first 32 hex characters of SHA-256(tenant)>`.
Use an independently approved tenant, region and bucket owner; verify the
name is available **in your own account**, never use a conflicting third-party
bucket or rename the target silently. Exact region, origin, owner, bucket,
CA digest and requested retention days are part of the target identity.
Every S3 API call includes `ExpectedBucketOwner`. Before writing or reading,
the adapter checks the bucket's configured region, versioning and Object Lock.
It uses the scoped GetBucketLocation operation rather than requiring broad
ListBucket access for HeadBucket; AWS recommends HeadBucket for general
region discovery, while this pilot uses a known region and explicit bucket
policy. AWS documents [expected owner](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html),
[regional endpoints](https://docs.aws.amazon.com/general/latest/gr/s3.html),
and [GetBucketLocation](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketLocation.html).
A wrong owner/region, expired credential, authorization error or unverified
retention must stop delivery; no automatic redirect to another configured
target, account fallback, or cursor migration is permitted.

Example **only after sponsor approval and actual account/region verification**:

```sh
python -m integrations.wazuh.archive_delivery \
  --state /private/intake --endpoint "https://s3.$APPROVED_REGION.amazonaws.com:443" \
  --tenant "$APPROVED_TENANT" --exporter "$APPROVED_EXPORTER" \
  --aws-region "$APPROVED_REGION" --aws-account "$APPROVED_BUCKET_OWNER" \
  --ca /trusted/approved-aws-tls-ca.pem --credential-file /private/writer-session.json \
  --days "$APPROVED_RETENTION_DAYS"
```

All detached export, check and recovery commands accept the same AWS region
and account flags; use a separately authorized read-only role and the
original target identity. Credentials may rotate without changing the target;
changing account, region, CA, bucket or retention profile yields a new
target, never an old receipt. No raw session credential is written to output
or ledger. The CA file is independently configured and protected by the
operator. The explicit account check is a server-side request condition,
not proof of organization-level authorization.

Provision a dedicated, versioned general-purpose Object Lock bucket per
tenant with public access blocked, encryption and approved retention.
For both roles, scope only `s3:GetBucketLocation`,
`s3:GetBucketVersioning`, and `s3:GetBucketObjectLockConfiguration` to
the exact approved bucket. For the writer, scope `s3:PutObject`,
`s3:PutObjectRetention` (needed for explicit retain-until), `s3:GetObject`
(lost-ACK current-version HEAD), `s3:GetObjectVersion` and
`s3:GetObjectRetention` to the approved exporter object prefix.
For the separate reader use only `s3:GetObjectVersion` and
`s3:GetObjectRetention` on that prefix plus the scoped bucket checks.
Do not grant delete, bypass governance retention, cross-tenant access,
bucket admin or policy changes. A policy allowing PutObjectRetention
does not itself enforce the min/max allowed retention or COMPLIANCE mode;
the independently governed bucket policy and explicit service-side negative
tests are required. If using SSE-KMS, separately authorize the minimal
appropriate KMS operations and key policy. Do not write customer data,
create paid resources, or claim a free-tier entitlement.

The minimum CLI retention is one day and COMPLIANCE object versions cannot
normally be deleted before their expiry, even by administrators. Confirm
cost, service entitlement, retention, account lifecycle, cleanup after
expiry and export of redacted independently retained receipts **before**
writing even a disposable test object. Training sandboxes may forbid these
operations, expire early or limit administrative permissions. Do not bypass
sandbox policies or reuse AWS credentials outside their authorized scope.
Prefer a sponsor-approved dedicated trial account and a separate independent
reviewer, not a guided lab that disallows project deployment.

The additional pinned SDK contract runs offline using Stubber with
synthetic credentials; it verifies request shapes, exact owner pins, regional
configuration, conditional create, lost-ACK HEAD, exact-version read-back
and Object Lock requests. These are not actual AWS responses. The existing
MinIO lab remains a separate historical synthetic single-host test. An
authorized AWS pilot still needs all actual controls and signed independent
evidence in [PILOT_EVIDENCE_ADMISSION.md](PILOT_EVIDENCE_ADMISSION.md).

### First authorized target check without archive writes

Before delivering anything to an existing approved bucket, confirm the trial
plan/credit status, permission to make read requests, approved region,
tenant/exporter, retention profile and cleanup policy. The source-tree CLI
can now check bucket metadata without an intake directory or archive ledger:

```sh
python -m integrations.wazuh.archive_delivery --check-target \
  --endpoint "https://s3.$APPROVED_REGION.amazonaws.com:443" \
  --tenant "$APPROVED_TENANT" --exporter "$APPROVED_EXPORTER" \
  --aws-region "$APPROVED_REGION" --aws-account "$APPROVED_BUCKET_OWNER" \
  --ca /trusted/approved-aws-tls-ca.pem --credential-file /private/reader-session.json \
  --days "$APPROVED_RETENTION_DAYS"
```

The native AWS file-auth profile makes only the three read-only bucket
metadata calls (GetBucketLocation, GetBucketVersioning,
GetObjectLockConfiguration) with the expected owner condition; the SDK role
mode additionally verifies the session through regional STS. No object write/read, retention mutation, local
SQLite directory or cursor is touched. The compatible profile performs the
two applicable bucket metadata checks. Use a narrowly authorized reader
session and protect its credential file; these API requests still consume
service usage and require separate account authorization. An access denied,
region mismatch, versioning suspension or missing Object Lock returns exit 2
without a success report. Passing returns `ARCHIVE_TARGET_METADATA_VERIFIED`
and the target digest; it does not prove write authorization, individual
version retention, budget, remote pilot or production acceptance. A separate
approved actual write/read-back/restore and independent review remain
mandatory. No free-plan eligibility or eventual cost is inferred.

`--check-target` rejects a state or limit flag, and is mutually exclusive
with `--verify-batch`; regular archive delivery/verification requires state.
A verify request cannot include a batch limit or silently become a delivery
even when an empty batch ID is supplied.

### Native AWS SDK role session (preferred for the disposable Free Plan pilot)

An operator with an independently approved, already authenticated AWS SDK
session may use `--aws-session-role ROLE_NAME` **instead of**
`--credential-file`. This selector is the exact IAM role **name**, not an ARN,
token, password or other credential. The role must be in the same AWS account
as the expected bucket owner. The SDK may use a trusted operator-configured
credential provider (for example, a temporary assumed-role profile or instance
role). Do not use attacker-controlled credential configuration, broad
administrative roles, persistent access keys or SDK wire/debug logging. No
credential file is required or created by the archive adapter in this mode.

The adapter freezes one temporary credential set in memory, requires a
session token, sends those exact credentials to the official regional STS
HTTPS endpoint (trusted CA, bounded timeouts, no proxy), and accepts only an
`assumed-role` identity for the exact expected account and role name.
Root, IAM user sessions, different roles/accounts, missing temporary
credentials and failed STS requests fail closed before S3 or local ledger
access. The same frozen credentials configure the S3 client; no second
provider lookup can silently substitute a different identity. Credentials
are not returned in CLI reports or written to the ledger. Session expiry
requires a fresh authorized invocation; there is no automatic role rotation
mid-operation. The SDK itself can use existing provider caches; do not share
or export them. The bucket/retention/CA target identity remains stable across
authorized credential rotations and independent writer/reader roles. Verified
identity does not prove least privilege, Free Plan eligibility, or approval.

For the first read-only check of an existing, independently approved target:

```sh
python -m integrations.wazuh.archive_delivery --check-target \
  --endpoint "https://s3.$APPROVED_REGION.amazonaws.com:443" \
  --tenant "$APPROVED_TENANT" --exporter "$APPROVED_EXPORTER" \
  --aws-region "$APPROVED_REGION" --aws-account "$APPROVED_BUCKET_OWNER" \
  --ca /trusted/approved-aws-tls-ca.pem --aws-session-role "$APPROVED_READER_ROLE" \
  --days "$APPROVED_RETENTION_DAYS"
```

A successful report includes `expected_aws_role_verified: true` in addition
to the prior metadata checks. It still has false write authorization,
object-retention proof, budget verification and pilot acceptance flags.
Delivery, detached export and recovery accept the same mutually exclusive
credential selector, with independently scoped writer/reader roles. Do not
perform a compliance-mode write until the specific immutable retention
duration, resource plan, cleanup, Free Plan eligibility and independent
operational authority are established. See [AWS SDK credential providers](https://docs.aws.amazon.com/sdkref/latest/guide/standardized-credentials.html)
and [STS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).
The new tests use synthetic STS identities and mocked SDK responses; AWS
account observations are not inferred from them.
