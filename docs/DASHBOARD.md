# Security Command Center

Generate a static HTML dashboard from genuine SARIF and governance outputs:

```sh
python governance_cli.py --inventory labs/inventory.json --registry labs/registry.json > governance.json
python scanner.py --mode audit --sarif results.sarif
python dashboard.py --sarif results.sarif --governance governance.json --output dashboard.html
```

Open dashboard.html locally. Optional `--serve` exposes a read-only JSON API on loopback only, using a randomly generated token supplied via AGENTIC_DASHBOARD_TOKEN. In-memory tenant/role separation is tested; the CLI provisions one local tenant. Never expose this development server to the internet; production OIDC, TLS, persistent storage, audit retention and operational monitoring are not implemented. Reports show aggregated counts only, not raw findings or secrets.
