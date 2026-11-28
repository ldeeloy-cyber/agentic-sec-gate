import argparse
import json
import os
import re
import sys
from pathlib import Path

RULES = [
    {
        "id": "AI-NHI-001",
        "name": "ExposedAIProviderCredential",
        "severity": "error",
        "owasp": "OWASP LLM02 / NHI Governance",
        "title": "Exposed AI provider API key or credential in source code",
        "description": (
            "Hardcoded LLM/Agent API keys compromise Non-Human Identities (NHI). "
            "Inject secrets dynamically via an enterprise vault (e.g., CyberArk Conjur, HashiCorp Vault, AWS Secrets Manager)."
        ),
        "pattern": re.compile(
            r"(sk-[a-zA-Z0-9]{20,}|sk-ant-[a-zA-Z0-9\-_]{20,}|AIza[0-9A-Za-z\-_]{35}|hf_[a-zA-Z0-9]{25,})"  # nosec
        ),
    },
    {
        "id": "AI-AGT-002",
        "name": "ExcessiveAgencyUnsafeTool",
        "severity": "error",
        "owasp": "OWASP LLM06 (Excessive Agency)",
        "title": "AI Agent configured with excessive permissions or unrestricted execution",
        "description": (
            "Autonomous agents enabled with unrestricted code/shell execution or wildcard (*) permissions "
            "violate the principle of least privilege."
        ),
        "pattern": re.compile(
            r"(['\"]?(?:allow_code_execution|shell|auto_approve)['\"]?\s*[:=]\s*True|"
            r"['\"]?permissions['\"]?\s*[:=]\s*['\"]\*['\"]|dangerously_allow_all)",  # nosec
            re.IGNORECASE,
        ),
    },
    {
        "id": "AI-PRM-003",
        "name": "DirectPromptInjectionRisk",
        "severity": "warning",
        "owasp": "OWASP LLM01 (Prompt Injection)",
        "title": "Direct external variable interpolation inside System Prompt",
        "description": (
            "Interpolating external user input directly into a system_prompt enables Prompt Injection "
            "and instruction hijacking attacks."
        ),
        "pattern": re.compile(
            r"(system_prompt|system_message)\s*=\s*f['\"].*\{.*\}.*['\"]",  # nosec
            re.IGNORECASE,
        ),
    },
    {
        "id": "AI-MCP-004",
        "name": "InsecureMcpTransport",
        "severity": "warning",
        "owasp": "OWASP LLM07 / MCP Security",
        "title": "MCP server or AI tool endpoint communicating over unencrypted HTTP",
        "description": (
            "Cleartext HTTP connections to Model Context Protocol (MCP) servers or external tools "
            "expose session tokens and sensitive agent payloads."
        ),
        "pattern": re.compile(
            r"(mcp_server|tool_endpoint|base_url)\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)",  # nosec
            re.IGNORECASE,
        ),
    },
]


def scan_directory(target_dir: str) -> list[dict]:
    findings = []
    valid_exts = {".py", ".yaml", ".yml", ".json", ".env", ".toml", ".ts", ".js"}
    ignore_dirs = {".git", ".venv", "venv", "node_modules", "__pycache__"}

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for fname in files:
            fpath = Path(root) / fname
            if fpath.suffix.lower() not in valid_exts and not fname.startswith(".env"):
                continue
            try:
                lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

            for line_num, line in enumerate(lines, start=1):
                if "# nosec" in line:
                    continue
                for rule in RULES:
                    if rule["pattern"].search(line):
                        findings.append(
                            {
                                "rule_id": rule["id"],
                                "name": rule["name"],
                                "severity": rule["severity"],
                                "owasp": rule["owasp"],
                                "title": rule["title"],
                                "description": rule["description"],
                                "file": fpath.as_posix(),
                                "line": line_num,
                            }
                        )
    return findings


def export_sarif(findings: list[dict], output_path: str) -> None:
    sarif_report = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentic-sec-gate",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/ldeeloy-cyber/agentic-sec-gate",
                        "rules": [
                            {
                                "id": r["id"],
                                "name": r["name"],
                                "shortDescription": {"text": r["title"]},
                                "fullDescription": {"text": r["description"]},
                                "defaultConfiguration": {"level": r["severity"]},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": f["severity"],
                        "message": {"text": f"[{f['owasp']}] {f['title']} — {f['description']}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f["file"]},
                                    "region": {"startLine": f["line"]},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
    Path(output_path).write_text(json.dumps(sarif_report, indent=2, ensure_ascii=False), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Security Gate for AI Agents & Non-Human Identities")
    parser.add_argument("--path", default=".", help="Directory to scan")
    parser.add_argument("--sarif", default="ai-sec-results.sarif", help="Output SARIF file path")
    parser.add_argument("--fail-on-error", action="store_true", help="Exit 1 if severity=error findings exist")
    args = parser.parse_args()

    findings = scan_directory(args.path)
    export_sarif(findings, args.sarif)

    print(f"\n[agentic-sec-gate] Total findings: {len(findings)}")
    for f in findings:
        print(f" - [{f['severity'].upper()}] {f['rule_id']} ({f['owasp']}) -> {f['file']}:{f['line']} | {f['title']}")

    has_errors = any(f["severity"] == "error" for f in findings)
    if args.fail_on_error and has_errors:
        print("\n[BLOCKED] Critical AI Security / NHI findings detected.")
        sys.exit(1)


if __name__ == "__main__":
    main()
