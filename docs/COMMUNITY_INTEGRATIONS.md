# Community integration acceptance — RC4

The CI job downloads exact release assets with SHA-256 pins from upstream release metadata: OpenBao 2.7.3, OPA 1.23.2, CycloneDX CLI 0.33.1. The checksums establish identity against the selected bytes, not independent signature verification. Review updates and advisories before upgrading. No new Actions are required.

Run on disposable Linux x86_64 with Python 3.11, curl, openssl, tar and coreutils:
```sh
bash integrations/community/install.sh /tmp/agentic-community-tools
python integrations/community/lab.py --bao /tmp/agentic-community-tools/bao --opa /tmp/agentic-community-tools/opa --cdx /tmp/agentic-community-tools/cdx
```
Use a fresh private directory instead of a shared path. Do not run as root. OpenBao uses in-memory storage, a generated TLS certificate trusted only by the lab and loopback only. Root initialization credentials remain in memory; restricted token may read only one entity and is revoked. No credentials are logged. The real Vault-compatible metadata adapter uses the default TLS verifier or an explicit trusted CA. OPA evaluates a Rego policy against governance report and real observed metadata; negative scenarios exercise high findings, disabled identity, extra policy and missing data. CycloneDX validates the emitted 1.6 component/dependency subset and rejects invalid input. This is not proof of full AI/ML BOM coverage. A failure blocks the package gate.

Production gaps: OpenBao lab does not validate commercial CyberArk or Vault installations; real JWT/SPIFFE federation, certificate rotation, effective policy evaluation, actual secret delivery, HA, SIEM, independent review and live model tests remain separate. OPA is an acceptance policy, not yet a distributed runtime PDP. Do not deploy the in-memory lab server or its certificate to production.

Sources: https://openbao.org/api-docs/ ; https://www.openpolicyagent.org/docs/cli ; https://github.com/CycloneDX/cyclonedx-cli.
