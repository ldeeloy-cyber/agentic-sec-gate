"""Local Security Command Center: validated summaries, no raw source or secret data."""
import argparse
import hashlib
import hmac
import html
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gate_core import GateError
from governance import read_json, require, identifier

LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def count(value):
    require(type(value) is int and 0 <= value <= 10_000_000, "Invalid report count")
    return value


def summarize(sarif, governance):
    require(isinstance(sarif, dict) and sarif.get("version") == "2.1.0", "Expected SARIF 2.1.0")
    runs = sarif.get("runs")
    require(isinstance(runs, list) and 0 < len(runs) <= 100, "Invalid SARIF runs")
    counts = {level: 0 for level in LEVELS}
    for run in runs:
        require(isinstance(run, dict), "Invalid SARIF run")
        results = run.get("results", [])
        require(isinstance(results, list) and len(results) <= 100000, "Invalid SARIF results")
        for result in results:
            require(isinstance(result, dict), "Invalid SARIF result")
            props = result.get("properties", {})
            require(isinstance(props, dict), "Invalid SARIF properties")
            severity = props.get("severity")
            require(isinstance(severity, str) and severity in LEVELS, "Unknown severity")
            counts[severity] += 1
    require(isinstance(governance, dict) and governance.get("schema_version") == 1, "Invalid governance report")
    status = governance.get("status")
    require(status in ("BLOCKED", "REVIEW", "PASSED"), "Invalid governance status")
    g = governance.get("counts")
    require(isinstance(g, dict), "Missing governance counts")
    high, medium = count(g.get("HIGH")), count(g.get("MEDIUM"))
    require(status == ("BLOCKED" if high else "REVIEW" if medium else "PASSED"), "Inconsistent governance status")
    risk = count(governance.get("risk_score"))
    require(risk == min(100, 25 * high + 10 * medium), "Inconsistent risk score")
    return {"schema_version": 1, "scan_findings": counts, "scan_total": sum(counts.values()),
            "governance_status": status, "governance_risk": risk,
            "governance_findings": {"HIGH": high, "MEDIUM": medium},
            "agents": count(governance.get("agent_count")), "identities": count(governance.get("identity_count")),
            "tools": count(governance.get("tool_count"))}


def render(summary):
    labels = [("Agents", summary["agents"]), ("Identities", summary["identities"]),
              ("Tools", summary["tools"]), ("Static findings", summary["scan_total"]),
              ("Governance risk (heuristic)", summary["governance_risk"])]
    cards = "".join(f"<article><strong>{html.escape(label)}</strong><b>{value}</b></article>" for label, value in labels)
    rows = "".join(f"<tr><td>{level}</td><td>{summary['scan_findings'][level]}</td></tr>" for level in LEVELS)
    status = html.escape(summary["governance_status"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Agentic Sec Gate | Security Command Center</title>
<style>body{{font:16px system-ui;background:#101a28;color:#eef5fa;max-width:1000px;margin:auto;padding:30px}}
header{{border-bottom:1px solid #476075;padding-bottom:20px}}section{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}}
article{{background:#1e3042;padding:18px;border-radius:10px}}article b{{display:block;color:#7de0ce;font-size:32px;margin-top:12px}}
table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:10px;border-bottom:1px solid #476075}}p{{color:#becfdf}}</style>
</head><body><header><h1>Security Command Center</h1><p>Agentic Sec Gate — derived from supplied reports, not live telemetry.</p></header>
<h2>Governance: {status}</h2><section>{cards}</section><h2>Static findings</h2>
<table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>{rows}</tbody></table>
<p>Risk score is a documented heuristic, not CVSS. A zero count is not proof of security.</p></body></html>"""


def credential_hash(token):
    require(isinstance(token, str) and 32 <= len(token) <= 512 and token.isascii(), "Invalid API token")
    return hashlib.sha256(token.encode()).digest()


class ReportStore:
    """In-memory tenant isolation. Provision tokens and reports outside the HTTP API."""
    def __init__(self):
        self._credentials = {}
        self._reports = {}

    def provision(self, tenant, token, role, summary):
        identifier(tenant)
        require(role in ("viewer", "admin"), "Unknown dashboard role")
        digest = credential_hash(token)
        require(digest not in self._credentials, "Duplicate API token")
        require(tenant not in self._reports or self._reports[tenant] == summary, "Conflicting tenant report")
        self._credentials[digest] = (tenant, role)
        self._reports[tenant] = json.loads(json.dumps(summary))

    def access(self, token, tenant, role="viewer"):
        try:
            digest = credential_hash(token)
        except GateError:
            return None
        for expected, (owner, assigned) in self._credentials.items():
            if hmac.compare_digest(digest, expected) and owner == tenant and (role == "viewer" or assigned == role):
                return json.loads(json.dumps(self._reports[tenant]))
        return None


def handler(store):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            return  # Never log bearer credentials, URL or source content.

        def do_GET(self):
            parts = self.path.split("/")
            if len(parts) != 5 or parts[1:3] != ["api", "v1"] or parts[4] != "summary":
                self.send_error(404)
                return
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            result = store.access(token, parts[3])
            if result is None:
                self.send_error(403)
                return
            data = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sarif", required=True)
    parser.add_argument("--governance", required=True)
    parser.add_argument("--output", default="dashboard.html")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        summary = summarize(read_json(args.sarif), read_json(args.governance))
        Path(args.output).write_text(render(summary), encoding="utf-8")
        if args.serve:
            store = ReportStore()
            store.provision("local", os.environ.get("AGENTIC_DASHBOARD_TOKEN", ""), "viewer", summary)
            with ThreadingHTTPServer(("127.0.0.1", args.port), handler(store)) as server:
                print("Local API: /api/v1/local/summary", file=sys.stderr)
                server.serve_forever()
        return 0
    except (GateError, OSError, ValueError):
        print("INCOMPLETE: dashboard input or configuration invalid", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
