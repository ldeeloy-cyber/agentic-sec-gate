# Security Command Center

Generate a static HTML dashboard from genuine SARIF and governance outputs:

```sh
python governance_cli.py --inventory labs/inventory.json --registry labs/registry.json > governance.json
python scanner.py --mode audit --sarif results.sarif
python dashboard.py --sarif results.sarif --governance governance.json --output dashboard.html
```

Open dashboard.html locally. Optional `--serve` exposes a read-only JSON API on loopback only, using a randomly generated token supplied via AGENTIC_DASHBOARD_TOKEN. In-memory tenant/role separation is tested; the CLI provisions one local tenant. Never expose this development server to the internet; production OIDC, TLS, persistent storage, audit retention and operational monitoring are not implemented. Reports show aggregated counts only, not raw findings or secrets.

The stacked v3.1 candidate additionally provides a separate single-node Enterprise read-only API. It uses online HTTPS introspection and local durable reports/memberships/access decisions. Production IdP, TLS ingress, HA database and independent security/operations acceptance remain open. See [Enterprise pilot](ENTERPRISE_PILOT.md).
