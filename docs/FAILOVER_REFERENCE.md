# Distributed worker crash reference

The disposable enterprise integration lab exercises two independent runtime worker
processes against one TLS-verified PostgreSQL ledger and an external mTLS OPA PDP.
For each of the existing SPIRE and Keycloak issuer paths it now tests an abrupt
worker interruption after a committed grant claim, not merely an orderly restart.

## Acceptance scenario

1. Start two isolated workers and issue a fresh synthetic balance grant.
2. The **lab administrator only** installs a temporary completion-delay trigger
   scoped to this exact grant in the disposable database. No production schema,
   runtime authorization policy, credentials or access grants are modified.
3. Invoke the first worker, confirm `CLAIMED` through an independent PostgreSQL
   connection while its HTTP request is still pending, and SIGKILL its isolated
   process group. Require transport loss rather than an application response.
4. Remove the test trigger. Confirm the grant remains `CLAIMED` and the audit
   sequence is exactly `ISSUED,CLAIMED`. The surviving worker must deny replay
   and allow a separately issued grant to reach `COMPLETE`.
5. Start a replacement worker. It must also deny replay while serving a new
   grant successfully. Existing offline-PDP and database-outage denial checks
   remain in place.

The four focused Python tests check the process-interruption harness (including
missing claim, early response and unisolated process rejection). The community
integration CI runs the PostgreSQL, PDP and identity-provider scenario end to end.
The full integration result must be green before claiming this evidence.

## Security and scope boundaries

A `CLAIMED` grant with an uncertain outcome is not automatically retried,
released, rolled back or reissued for the same operation. Reconciliation of
real external effects requires an authorized operator and domain-specific
idempotency/transaction evidence. The reference uses synthetic, non-side-effecting
tools; it does not prove exactly-once execution against real payment systems.
A surviving worker handling an independent request is not a latency or uptime
SLA. This is one disposable CI host with two worker processes and a single
PostgreSQL server; it is not a verified multi-node Kubernetes deployment,
database/identity/PDP HA, regional DR, or enterprise failover certification.

## 2026-12-21 — evidence aggregation regression

PR #26 run [50898957834](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/50898957834)
passed the real community job with 114 unique checks, including both issuer crash
scenarios. The final Security Gate failed because the showcase parser had a
100-check limit shared by every report. The correction assigns a finite 128-check
budget only to `community-report.json`, requires its declared integer total to
match the unique list, retains all other report bounds and validation, and does
not truncate results. Parser regression tests exercise the actual 114-check
size, the upper bound, duplicates and malformed/failed evidence, and a complete
showcase render. New exact-head CI must qualify the fix; a prior successful
community job alone is not full pipeline acceptance. No production HA claim.


## Shared admission control and operator stop (P2.3)

A new, **fresh-schema reference** places shared admission in PostgreSQL, not
in-process worker counters. Use dedicated, non-inheriting service logins:
`agentic_worker`, `agentic_reviewer`, `agentic_auditor` and
`agentic_operator`; `agentic_owner` is a non-login, non-superuser schema
owner. The trusted administrator provisions these roles and applies
`integrations/enterprise/schema.sql` to a new disposable database. There is
no automated migration for an existing ledger. Never drop an existing ledger
or reissue uncertain grants to upgrade. A separately reviewed, backed-up
migration must retain grants, stop state, quota state, and audit evidence.
The new worker calls `agentic.claim_guarded` and the reviewer calls
`agentic.approve_guarded`; missing functions fail closed rather than falling
back to older unguarded functions. Old workers cannot use the new schema's
removed entry points.

The trusted owner provisions a budget for each exact principal fingerprint
(as computed by `enterprise_runtime.fingerprint` from the authenticated
principal, not a client-provided counter). Example for an isolated lab:

```sh
python -c 'from enterprise_runtime import fingerprint; print(fingerprint("spire-finance"))'
```

Using only a trusted administrator session, substitute that exact digest in
this provisioning statement and repeat for the independently authorized
Keycloak principal as required:

```sql
INSERT INTO agentic.claim_limits(principal,max_claims,window_seconds)
VALUES ('REPLACE_WITH_EXACT_64_HEX_PRINCIPAL_FINGERPRINT',100,600);
```

- A missing singleton control row or missing budget is a denial. The bounded
  quota (1–1000 successful claims per 60–3600 seconds) is anchored at the first
  accepted claim/reset after expiry, evaluated using the database clock.
  This limits **successful grant claims**, not all authentication or network
  requests; ingress throttling and DoS protection remain external.
- The lock order is shared control, scoped budget, then grant update. The
  claim transition, audit and quota charge commit in one transaction.
  A denied or already-consumed grant never increments the counter. Concurrent
  workers with different grant IDs observe the same quota. Database outages
  and uncertain query results fail closed without client retries. Backward
  database time relative to a window start denies rather than resetting it.
- The separate operator login runs the fixed SQL function (TLS with
  `sslmode=verify-full`, independently managed credentials):

```sql
SELECT agentic.stop_runtime();
```

  STOP persists globally and serializes with new claims and approvals; the
  first commit creates a durable actor/timestamp audit event. Subsequent calls
  are idempotent. No runtime or reviewer reset function exists. A previously
  committed claim **may complete its audit** after STOP; the function does not
  cancel already-running work or undo external effects. An uncertain claim
  must never be released or replayed. Any deliberate recovery/re-enable must
  be a separately authorized maintenance procedure, not worker automation.
  Worker, reviewer and auditor cannot stop or change the latch/budget; operator
  cannot claim, approve, complete or edit audit rows.

The reference serializes admission through one database lock; this is a
deliberate conservative design, not horizontal database throughput or
availability. The new live checks race two distinct grants against a
one-claim budget for each real issuer, test absent policy, a fresh worker with
an exhausted budget, simulated backward clock and elapsed window, missing
control row, operator-only stop, both workers and reviewer after committed
stop, in-flight audit completion, restart persistence and idempotent stop
audit. Clock manipulation and missing-row restoration are explicitly
disposable owner-driven test fixtures, not production reset operations.
All acceptance claims require exact CI evidence.

Still unqualified: separate hosts/UIDs, HA PostgreSQL/OPA/identity plane,
target network default-deny egress, externally enforced ingress throttling,
SLO/RPO/RTO and recovery drills, real side-effect fencing, immutable remote
audit and independent target pilot. No production HA or release approval is
implied by this reference.

## P2.3 synchronous ledger replica and controlled promotion candidate

A separate disposable Linux lab uses two PostgreSQL containers on a dedicated
Docker network and the same pinned image as the existing federation lab.
The primary and standby listen only on loopback-published host ports; libpq
requires verified TLS to both, and physical base backup and WAL streaming
use a separate replication account, password file and verified primary
certificate. The primary is configured for synchronous remote apply only
after the named standby is observed streaming. No automatic failover or
automatic restart of the old writer is implemented.

The lab uses the actual guarded schema and restricted worker/operator roles,
claims one uncertain synthetic grant, completes another, exercises the
shared claim quota, and commits global STOP. It compares the standby's
visible grants, ordered audit transitions, quota and latch against the old
primary. It kills the disposable old primary and verifies it has stopped
and its endpoint denies connections **before** granting promotion. After
promotion it requires exact ledger state, denied uncertain and completed
replay, denied new claims, idempotent STOP audit and continued old-writer
shutdown. There is no real operation retry or release of uncertain grants.
This deliberately tests safety after failover, not service availability after
STOP. A single-container promotion is not real host fencing or quorum.

The 18 planned real checks are required by the package gate and the
showcase; three targeted unit regressions exercise the fencing order,
fencing failure and private staged credential properties. Exact candidate CI
must pass before claiming the replication acceptance. Separate fault domains,
a real quorum/fencing system, failback/rebuild, ongoing synchronous protection
after promotion, target SLO/RTO/RPO, external managed identity/PDP resilience
and immutable audit remain unqualified. No production failover action.

The real PostgreSQL HA job passed all 18 scenarios on head
`c69837764be59d22a85d906956faebcd36d7a804`
([run 51665905278](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51665905278/job/159706212003))
and again on `2b80b6ad6e6e9c0e37a3c772ce72c684a5877532`
([run 51666196736](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51666196736/job/159707157545)).
These are actual same-host, two-container, controlled-promotion lab
observations. They do not establish arbitrary multi-host fencing, automatic
failover, post-promotion redundancy, or production HA.

### Replacement standby and second controlled promotion (candidate)

The follow-up rebuilds redundancy from the promoted writer via a new physical
base backup into a fresh volume and a distinct verified TLS identity. The
original fenced primary is never restarted. The new replica must stream via
verified TLS, then support synchronous remote apply and reproduce the exact
guarded grant, quota, STOP and audit state. A second controlled promotion is
allowed only after both old writers are observed stopped and inaccessible.
Replay and post-STOP admissions must remain denied, and the STOP audit must
remain unchanged. The package/showcase require all 26 checks (18 prior + 8
new). Exact CI is required before claiming this new recovery acceptance.
All three containers remain in one host/fault domain: this is a controlled
replacement procedure, not automated leader election, cross-host fencing,
RTO/RPO measurement or production high availability.

The actual expanded PostgreSQL HA job passed all **26/26** scenarios on
head `dfa7bc8d2aff553fd1995aed514f5a18a7d56f2a`
([run 51782444338, job 160084760542](https://github.com/ldeeloy-cyber/agentic-sec-gate/actions/runs/51782444338/job/160084760542)).
This includes a fresh base backup from the promoted writer, verified TLS,
renewed synchronous remote apply, exact replacement state, both previous
writers fenced and a second successful promotion preserving STOP/replay
protection and idempotent audit. All nodes were on a single disposable host.


## Read-only preflight for an authorized multi-host pilot

The standalone `integrations.community.postgres_ha_probe` samples both
explicitly supplied PostgreSQL endpoints using a dedicated observer, not the
application worker, operator or administrator. Provision the following role
through the database administrator on the writer (replicated to the standby),
with a secret provisioned through the approved credential process:

```sql
CREATE ROLE agentic_ha_observer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT pg_monitor TO agentic_ha_observer;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO agentic_ha_observer;
```

Do not grant this role runtime schema access or application privileges.
Supply separate, owner-only PostgreSQL password files in owner-only
directories; each entry must match the corresponding endpoint, database
`postgres` and login `agentic_ha_observer`. Supply the approved endpoint TLS
trust files. Run from the repository root, substituting authorized values:

```sh
python -m integrations.community.postgres_ha_probe \
  --primary-host primary.example.invalid --primary-ca /trusted/primary.pem \
  --primary-pgpass /private/primary/pgpass \
  --standby-host standby.example.invalid --standby-ca /trusted/standby.pem \
  --standby-pgpass /private/standby/pgpass \
  --application agentic_standby --sender-host primary.internal.example.invalid \
  --max-lag-bytes 16777216
```

The receiver's expected sender host is the actual replication connection
host as configured on the standby, not necessarily the external writer
endpoint. The probe uses hostname-verified TLS, a read-only transaction
default, short timeouts, fixed catalog-only SQL, and requires matching
cluster identity, primary/recovery roles, a unique synchronous TLS sender,
streaming receiver and bounded observed replay lag. It emits a redacted
JSON sample or a nonzero exit with a generic error. The sequential sample
does not establish simultaneous consistency, worker session settings,
physical host independence, quorum/fencing, RPO/RTO or production HA.
Confirm these separately using the approved multi-host acceptance plan.
The disposable lab exercises the probe against both replica generations
and denies observer runtime mutation; the lab and candidate CI are not
a multi-host pilot.

For an authorized multi-host drill, record fault-domain proof, fencing, partition/concurrency, reinstated protection and RTO/RPO evidence under the [signed pilot evidence admission contract](PILOT_EVIDENCE_ADMISSION.md#multi-host-ha-controls). Admission checks the signed packet, not the physical topology or correctness of external observations.

## AWS control-plane placement collection (non-production reference)

After the sponsor separately authorizes an isolated lab, confirms its Free
plan/credits, cost and duration, and provisions two approved instances, the
read-only collector checks the specific pair against AWS control-plane
metadata. It requires an already authenticated, temporary assumed-role
session in the **expected account**, then an active Free plan with positive
unexpired credits. It never lists arbitrary instances or creates, stops,
promotes or modifies any resources. Use only the approved STS identity,
Free Tier read, EC2 DescribeInstances and DescribeAvailabilityZones actions.
A role or plan mismatch stops before the instance query.

The sponsor supplies a private, exact JSON placement plan, separately from
the signed external pilot acceptance plan. Keep it in a mode-0700 directory,
mode-0600 file, and obtain its SHA-256 pin out of band. Fields:

| Field | Contract |
| --- | --- |
| schema_version, scope | integer 1, `isolated-nonproduction-pilot` |
| account, region | Exact approved commercial AWS account ID and region |
| pilot_id, source_commit | Approved pilot label and exact tested source SHA (40 lowercase hex) |
| vpc | Exact approved VPC ID |
| nonce | Fresh independent 32-byte random value, lowercase hex |
| nodes | Exactly two objects, each having `role` (`primary` or `standby`), `instance_id`, `private_ip` (approved RFC1918 address) |

The resource owner explicitly tags each approved instance with
`AgenticSecGatePilot` (pilot ID), `AgenticSecGateRole` (primary or standby)
and `AgenticSecGateSource` (source SHA). Tags are operator-controlled labels,
not proof of code execution or a signed attestation; independently verify
the source and identities before executing the actual drill.

From an exact candidate checkout, with the private plan prepared and the
approved temporary session active:

```sh
python3 -m admin.aws_ha_metadata \
  --plan /private/placement-plan.json \
  --plan-sha256 APPROVED_PLACEMENT_PLAN_SHA256
```

This requests only the two pinned instance IDs. It checks reservation owner,
instance state, required IMDSv2, VPC, separate subnets, expected private IPs,
exact role/pilot/source tags and distinct standard AZ **IDs** from AWS
metadata. It emits a redacted `DISTINCT_STANDARD_AZS_REPORTED` JSON sample
or exit 2 with a generic error. Each role binding has a keyed SHA-256
commitment over the private plan fields and observed subnet/AZ ID; the
reviewer needs the private nonce, plan and independently obtained placement
metadata to compare it. The nonce is not an independent signature and the
timestamp is the operator's clock, not a provider timestamp.

This sample does **not** verify network isolation, database endpoint
identity, actual deployed commit, physical host independence beyond AWS
reported placement, RTO/RPO, partition/fencing, or independent observation.
Keep it private with actual provider observations and separately verify
the PostgreSQL TLS endpoint-to-instance bindings, both node workloads,
the independent fault-domain evidence, fencing and failback drills. Review
against the full signed pilot acceptance contract; no automatic admission or
GA claim follows. Synthetic tests, including hash-locked JMESPath response
projection in the existing read-only WORM CI lane, never access AWS.
