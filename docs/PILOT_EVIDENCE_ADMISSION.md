# Signed external pilot evidence admission

This is an offline intake contract for an **authorized, isolated non-production
pilot**. It is not a tool to deploy infrastructure, generate evidence for an
unexecuted drill, approve GA, validate the truth of signed assertions, or
replace an independent environment/architecture reviewer. No real pilot
or external signer is currently represented by the repository's tests.

## Trust inputs

The authorized sponsor and environment owner must agree the actual scope,
budget, fault domains, test data, operator roles, recovery targets, retention
policy and rollback before operating any resources. Keep the raw plan and
evidence in an approved private environment. Obtain the expected plan SHA-256,
exact tested source commit and authorized owner's **Ed25519 SPKI DER SHA-256**
through the trusted approval channel, not from the untrusted evidence packet.
Use a fresh, independently assigned, unpredictable 32-byte nonce encoded in
lowercase hex for each plan. A new run/plan, different commit, owner or threshold
requires a new signed statement and unused nonce. The verifier consumes the
nonce in one independently governed local admission registry. This is not an
online cross-host registry, trusted timestamp or production approval.

The approved plan is exact JSON bytes with these keys and types; use the
actual independently approved values, never a fabricated value:

| Key | Contract |
| --- | --- |
| schema_version | integer 1 |
| scope | `isolated-nonproduction-pilot` |
| gate | `siem-worm` or `multi-host-ha` |
| pilot_id, owner | opaque approved ASCII identifiers (up to 64 characters, no secrets) |
| source_commit | exact 40 lowercase hex commit ID |
| owner_key_sha256 | independently approved 64 lowercase hex digest of signer SPKI DER |
| run_nonce | fresh, approved 64 lowercase hex nonce |
| thresholds | exact gate-specific object below |

For SIEM/WORM, thresholds contain only:
- `min_remaining_retention_seconds`: integer 1 to 315360000.

For multi-host HA, thresholds contain only:
- `min_fault_domains`: integer 2 to 16.
- `max_rto_seconds`: integer 1 to 86400.
- `max_rpo_seconds`: integer 0 to 86400.

These are input bounds, not recommended SLOs. The approved owner sets actual
thresholds based on pilot requirements; don't adjust them to pass a failed
drill. No defaults silently qualify an environment.

## Signed statement and underlying artifacts

The environment owner collects separate redacted evidence for each real
control. Keep each file at most 2 MiB, with no credentials, hostnames,
customer payloads, private keys or unrestricted database exports. Store
artifacts under the owner-only directory with filename
`sha256-<lowercase-artifact-digest>`, mode 0600, regular file, no symlinks or
hard links. Each control requires its own distinct evidence artifact.

The statement is exact JSON bytes, not a mutable spreadsheet or generated
self-assertion. Its keys are:

- `schema_version`: integer 1.
- `scope`, `gate`, `pilot_id`, `source_commit`, `owner`, `run_nonce`: exact
  corresponding approved plan fields.
- `plan_sha256`: independently pinned plan digest.
- `controls`: array of exact objects with `control` (one of the following
  required IDs), `result` (`PASSED` only for admission of successful claims),
  `artifact_sha256` (64 lowercase hex), `size_bytes` (actual positive byte
  count ≤ 2 MiB). Failed controls are preserved in operator records and
  require remediation, never relabeled to pass.
- `measurements`: gate-specific integer values below, based on actual
  observed drill results, not on targets or local CI.

### SIEM/WORM controls

| Control ID | Required underlying evidence |
| --- | --- |
| authorized_remote_endpoints | Authorized topology, separate systems, versions and scope |
| mutual_tls_identity_scope | Authenticated transport, approved trust and credential role |
| cross_tenant_index_deny | Denied unauthorized remote index access |
| cross_tenant_archive_deny | Denied unauthorized remote archive access |
| immutable_protected_version | Exact protected version/read-back and retention mode |
| admin_delete_and_reduce_denied | Approved disposable-object tests of privileged delete/reduction denial |
| outage_replay_reconciliation | Real outage/replay and event reconciliation |
| independent_detached_restore | Restore from separately retained receipt and storage with original intake unavailable |
| retention_threshold_alarm | Actual low-retention threshold failure/alert validation |
| remote_alert_correlation | Correlated alert delivery on approved remote SIEM |

Measurements contain only `remaining_retention_seconds` (at least the approved
minimum), `unauthorized_access_count` (0), and `unreconciled_batches` (0).
Each number is an integer.

### Multi-host HA controls

| Control ID | Required underlying evidence |
| --- | --- |
| independent_fault_domains | Owner/operator evidence of physical separation, not containers on one host |
| identity_tls_rotation | Real credential/trust rotation and rejection of superseded credentials |
| synchronous_replica_observed | Actual replication and read-only readiness samples |
| old_writer_fenced_before_promotion | Independently verified old writer isolation before promotion |
| network_partition_single_writer | Approved safe partition test and proof of one writer |
| concurrent_one_use_grants | Cross-node concurrency evidence with no duplicate invocation |
| kill_rate_state_propagation | Shared stop/quota behavior across actual workers |
| committed_state_recovery | Preserved committed grants, decisions and audit state |
| replacement_redundancy_and_failback | Rebuild/recover protection, fencing and failback drill |
| measured_rto_rpo | Timestamped recovery measurements against approved objectives |

Measurements contain only `fault_domains` (at least approved minimum, at most 16),
`rto_seconds` and `rpo_seconds` (nonnegative, not above approved maxima),
`lost_committed_grants` (0), and `unauthorized_invocations` (0).
Each number is an integer. The environment owner must define measured recovery
start/end and lost committed state in the approved drill evidence; the CLI
checks claims, not physical topology or clock accuracy.

## Admission command

The environment owner signs the exact statement bytes with the approved
private Ed25519 key, inside the owner's approved signing boundary; never
disclose a private key to the maintainer. A detached raw 64-byte signature
and public PEM key are supplied. For a key managed by OpenSSL, for example,
the owner's approved signing process can use `openssl pkeyutl -sign -rawin`
with the statement and private key. A signer with an HSM uses its approved
equivalent. The expected pin must originate independently of that packet.

Before admission, the authorized verifier creates a dedicated owner-only
receipt directory (mode 0700) on local storage that supports atomic hard links
and directory fsync. It must be separate from the raw artifact directory;
use the same registry for every plan/gate and preserve it under the approved
retention, backup and access-control policy. Do not use a disposable directory,
untrusted filesystem or a restored older snapshot. From the project checkout:

```sh
python -m integrations.provenance.pilot_admission \
  --plan /private/approved-plan.json --plan-sha256 "$APPROVED_PLAN_SHA256" \
  --source-commit "$AUTHORIZED_COMMIT" \
  --statement /private/pilot-statement.json --signature /private/pilot.sig \
  --public-key /trusted/owner-public.pem --key-sha256 "$APPROVED_OWNER_SPKI_SHA256" \
  --artifacts /private/pilot-evidence --receipt-directory /private/admission-registry
```

The reader performs an offline plan pin, exact commit, signer key, signature,
scope, control coverage, claimed measurement limits, private regular-file
and exact artifact hash/length verification. Only after those checks does it
atomically publish a complete mode-0600 receipt named by the SHA-256 of the
decoded nonce, using a no-replacement hard link and fsync. An existing nonce
entry (even a symlink), concurrent duplicate or storage failure fails closed.
The registry does not store raw nonces, artifacts or private paths. The CLI
requires the registry; library-only calls without it are dry verification and
explicitly return `receipt_recorded=false`. Successful CLI output includes
`receipt_recorded=true` and the opaque `admission_id`. It emits a redacted
`ADMITTED_FOR_REVIEW` summary or nonzero exit. It never emits raw artifacts,
credentials or private file paths. The evidence owner/reviewer still
independently validates the actual artifact contents, authenticates the
approved plan and owner's authority, checks chronological integrity and
scope, witnesses or confirms real controls, and decides whether to accept
the pilot. The report explicitly sets `independent_observation_verified=false`
and `production_acceptance=false`. It is not a substitute for a current
GitHub approval, genuine independent holdout, supplier attestation, or
verified-main GA release. Synthetic unit tests exercise the contract and
real signature validation; the tests do not certify any external environment.

The local registry prevents replay only while retained and used by all relevant
verifiers. It is not independently immutable: a privileged owner may delete
or roll it back, and separate registries do not coordinate. A crash/storage
failure after publication may leave a consumed nonce even if no success was
returned. Investigate through the approved registry owner and preserve the
receipt; do not delete it to retry. For distributed pilots, retain receipts in
independently governed immutable storage and coordinate admission with the
authorized verifier; those operational controls are not qualified by this CLI.


## Separate signed review of an admitted packet

The owner receipt is only intake. An authorized reviewer, separately appointed
through the approved review channel, can sign a review of the **exact** admitted
packet. The reviewer must actually examine the underlying redacted artifacts and
measurements against the approved controls. Never infer that the reviewer is
independent simply because two keys exist; the sponsor must verify authority,
separation of duties, custody of keys, chronology, external observations and
scope. This flow does not replace GitHub approval or mark a roadmap gate passed.

The sponsor independently provides an exact review-plan SHA-256 and distinct
authorized reviewer Ed25519 SPKI DER SHA-256. Do not trust the pin from the
packet. The original owner plan and all its trust pins, statement, signature,
public key, artifacts and original registry are still required. The review
plan is exact JSON bytes with the following keys, no extras:

| Key | Contract |
| --- | --- |
| `schema_version` | Integer 1 |
| `scope` | `isolated-nonproduction-pilot` |
| `purpose` | `separate-review-of-admitted-pilot` |
| `gate`, `source_commit` | Same verified owner gate and exact commit |
| `owner_plan_sha256`, `owner_statement_sha256` | Exact verified owner plan and statement SHA-256 |
| `admission_id`, `admission_receipt_sha256` | Exact retained owner receipt ID and byte digest |
| `reviewer` | Authorized opaque identity, distinct from owner (case-insensitive comparison) |
| `reviewer_key_sha256` | Independently pinned reviewer key, distinct from owner key |

The reviewer signs the exact statement bytes inside their own approved signing
boundary. Required keys: `schema_version`, `scope`, `purpose`, `gate`,
`source_commit`, `admission_id`, `admission_receipt_sha256`, `reviewer`
(all identical to review-plan values), `review_plan_sha256` (approved digest),
`controls`, `measurements`, `measurements_confirmed`, `decision`.
Each control is an exact object with `control`, `artifact_sha256` (same exact
digest as the owner statement), and `result` (`CONFIRMED` or `REJECTED`).
All ten controls must appear once. `measurements` is the exact typed object
from the owner's signed claims, not a substituted target or a modified
reported result. `measurements_confirmed` is a Boolean indicating whether
the reviewer confirms those claims. `decision` must be
`RECOMMEND_ACCEPTANCE` only when all controls and the measurements are
confirmed; otherwise it must be `REJECTED`. A rejection is retained and
cannot be re-labeled by this CLI. A new actual drill requires a new approved
owner plan, fresh nonce, new evidence and new review.

After receiving the separate signed review and independent trust pins, run:

```sh
python -m integrations.provenance.pilot_review \
  --owner-plan /private/approved-plan.json --owner-plan-sha256 "$APPROVED_PLAN_SHA256" \
  --source-commit "$AUTHORIZED_COMMIT" --owner-statement /private/pilot-statement.json \
  --owner-signature /private/pilot.sig --owner-public-key /trusted/owner-public.pem \
  --owner-key-sha256 "$APPROVED_OWNER_SPKI_SHA256" --artifacts /private/pilot-evidence \
  --registry /private/admission-registry \
  --review-plan /private/approved-review-plan.json --review-plan-sha256 "$APPROVED_REVIEW_PLAN_SHA256" \
  --review-statement /private/review-statement.json --review-signature /private/review.sig \
  --review-public-key /trusted/reviewer-public.pem --review-key-sha256 "$APPROVED_REVIEWER_SPKI_SHA256"
```

The verifier revalidates the original owner's signature, scope, measurements
and all artifact hashes, reconstructs the exact retained receipt, rejects a
missing, changed, linked, over-permissive or differently bound receipt, and
verifies the reviewer's distinct configured key and detached signature. It
atomically records a redacted `review-<admission_id>.json` next to the owner
receipt without replacing any existing review. Concurrent duplicates fail.
Both signed positive recommendations and signed rejections are recorded as
`SIGNED_REVIEW_RECORDED`; this status means a review record exists, not that
the pilot was accepted. In either case it explicitly sets
`review_independence_verified=false`,
`independent_observation_verified=false`, `production_acceptance=false` and
`release_acceptance=false`. Registry rollback/deletion, actual authority,
independent observation, secure retention and protected-main qualification
remain external controls. All test keys and observations are synthetic only.
