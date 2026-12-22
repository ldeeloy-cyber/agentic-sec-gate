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
