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
