# Stage 3 — Enterprise pilot reference (v3.1.0a1)

This candidate is stacked on the stable-release candidate. It is not a deployment to a customer's environment or a production security certification.

## Command Center reference

The original static dashboard and local token API remain unchanged. The new `agentic-enterprise-dashboard` CLI provides offline operator-managed report ingestion/membership and a loopback-only read API. It does not expose provisioning or revocation via HTTP.

Create a dedicated service account and a private directory (0700, owned by that account). Provision a subject using an exact IdP subject claim, never a display name or email guessed from a user request. Use existing, validated SARIF and governance reports.

```sh
mkdir -m 700 pilot-state
agentic-enterprise-dashboard --database pilot-state/reports.db \
  --issuer https://id.example.test/realms/pilot provision \
  --tenant alpha --subject opaque-subject-from-idp --role viewer \
  --sarif results.sarif --governance governance.json
```

Configure a confidential introspection client with narrowly scoped privileges. Provide its credential securely through the pilot's secret manager/service environment, **not** via command arguments or the repository. Example configuration (replace host, issuer, endpoint and client/audience only after confirming your authorized IdP contract):

```sh
agentic-enterprise-dashboard --database pilot-state/reports.db \
  --issuer https://id.example.test/realms/pilot serve \
  --endpoint https://id.example.test/realms/pilot/protocol/openid-connect/token/introspect \
  --audience agentic-dashboard --client-id agentic-introspector
```

Requires `AGENTIC_OIDC_CLIENT_SECRET`; optional `--ca-file` for a private CA. Introspection requires exact issuer, intended audience, non-expired and active access token, bearer token type and explicit access-token `typ` (Bearer or at+jwt). Validate the IdP's actual response contract before deploying; incompatible providers fail closed. Claims never provision roles or tenants. A token may belong to several explicitly provisioned tenants; membership is checked against the requested tenant and role. The read API is `GET /api/v1/alpha/summary` with an Authorization Bearer header. Use a trusted local TLS reverse proxy with request size/rate/concurrency limits and access log redaction; do not expose the raw development HTTP server.

Revocation is an offline operator command using the same database/issuer and `revoke --tenant alpha --subject opaque-subject-from-idp`. Online introspection is performed for every request; outages and invalid responses deny. Reports store aggregate counts, memberships retain the trusted subject, and audit stores tenant, decision, time and hashed issuer+subject (pseudonymous, not anonymous). No tokens, raw findings or raw introspection responses are stored. The audit is local, not immutable; database administrators can modify it. SQLite is single node, with serialized membership/read/audit transactions, and storage/audit failure denies access.

## Offline local recovery drill

Stop the dashboard and other writers, checkpoint SQLite and verify no WAL, SHM or journal sidecars remain. Use private owner-only directories (0700) and a new output path. The bounded reference recovery commands operate on an existing, trusted, quiesced dashboard database, not arbitrary SQLite uploads:

```sh
agentic-enterprise-dashboard --database pilot-state/reports.db \
  --issuer https://id.example.test/realms/pilot backup --output pilot-state/snapshot.db
agentic-enterprise-dashboard --database pilot-state/recovered.db \
  --issuer https://id.example.test/realms/pilot restore --snapshot pilot-state/snapshot.db \
  --sha256 SHA256_FROM_SEPARATE_TRUSTED_BACKUP_RECORD
```

Record the returned source digest separately from the backup and protect both under operator controls. Backups include pseudonymous subject/membership and audit metadata; never publish them, and use approved encrypted storage/retention. The operation checks private regular files, a 32 MiB budget, reference schema, SQLite integrity and foreign keys. Restore verifies the exact source digest and clears **all** memberships; it preserves report summaries and historic audit decisions, but cannot grant access until an operator explicitly re-provisions current approved membership. Re-grant a verified current subject against an existing recovered tenant without supplying or replacing the old reports:

```sh
agentic-enterprise-dashboard --database pilot-state/recovered.db \
  --issuer https://id.example.test/realms/pilot grant-membership \
  --tenant alpha --subject VERIFIED_SUBJECT --role viewer
```

This offline command only changes the membership row; it rejects unknown report tenants and invalid subjects/roles, and preserves reports and existing decision history. Never restore historical authorization automatically. Output is staged privately, then published to a new path without overwriting an existing database. Do not serve temporary recovery staging files. External authorization, retention, concurrent writers, immutable audit, encrypted storage, disaster recovery objectives and multi-node failover require independent target-environment qualification; this is not a production recovery solution.

## Acceptance before any corporate pilot

| Workstream | Evidence / outstanding gate |
| --- | --- |
| Scope and deployment | Written sponsor approval, test tenant and non-production data; isolated namespace/account, approved data retention, cost and rollback owner. No actual corporation has been selected. |
| Authentication | Real approved OIDC/Keycloak introspection, TLS/mTLS ingress and network isolation; token expiry/revocation and issuer/audience negative cases; rotation and IdP outage drill. New disposable Keycloak lab exercises real HTTPS introspection, audience isolation, tampered-token and untrusted-CA denial, separate offline memberships, local restart, member revocation and outage denial. Exact CI evidence required. Corporate IdP token rotation/revocation, ingress and tenant-specific deployment remain unqualified. |
| Authorization | Independently provisioned tenant membership, role matrix, cross-tenant denial, separation of operator and service roles, review of object access. |
| Durability | Restart and offline backup/restore with integrity, private ACLs and mandatory membership re-provisioning in the reference implementation; verify exact CI and target recovery drill. Migrate to separately managed TLS PostgreSQL or equivalent for multi-node operations. SQLite is not HA. |
| Availability | At least two workers and multi-node infrastructure; test node loss, network partitions, shared policy and kill/rate propagation, grant concurrency, recovery, RPO/RTO measured against sponsor-approved objectives. No cluster deployment claimed. |
| Telemetry | Authenticated remote Wazuh/OTLP collection with redaction, tenant partition and retention controls; replay/outage/alert delivery, immutable audit retention separately validated. No remote SIEM provisioned. |
| Red team and release | Exact-commit CI, independent real model holdout and adversarial/architecture review, prior RC5 stable release approved; no bypass. |

Fail pilot acceptance if unauthorized execution or cross-tenant access occurs, or if any critical control fails closed incorrectly. Collect evidence on the tested SHA, topology and actual integration versions; do not inherit earlier lab results as production evidence.
