#!/usr/bin/env python3
"""
agentic-sec-gate (v1.1) — CI/CD & Non-Human Identity (NHI) Security Gate for AI Agents & LLMs.
Zero external dependencies (Python standard library only).
Aligns industry-standard risk severities (CRITICAL, HIGH, MEDIUM, LOW) with OASIS SARIF 2.1.0.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Any

VERSION = "1.1.0"

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".yaml", ".yml", ".json", ".env", ".toml", ".ini", ".cfg", ".sh"
}

IGNORED_DIRS = {
    ".git", ".github", ".venv", "venv", "env",
    "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", "dist", "build"
}

# Mapping between industry risk severity and SARIF 2.1.0 protocol level
SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

DEFAULT_FAIL_SEVERITIES = {"CRITICAL", "HIGH"}

RULES: List[Dict[str, Any]] = [
    {
        "id": "AI-NHI-001",
        "name": "HardcodedAIProviderAPIKey",
        "severity": "CRITICAL",
        "cvss_score": "9.8",
        "framework": "OWASP LLM02 / NHI Governance",
        "short_description": "Exposed AI provider API key or credential in source code",
        "full_description": (
            "Hardcoded API keys for LLM or AI providers (OpenAI, Anthropic, Google AI, HuggingFace) "
            "expose Non-Human Identities (NHI) to credential theft and unauthorized consumption. "
            "Inject secrets dynamically via a corporate vault (e.g., CyberArk Conjur, HashiCorp Vault, AWS Secrets Manager)."
        ),
        "patterns": [
            re.compile(r"""(?i)(openai|anthropic|huggingface|hf|gemini|google_ai|cohere|mistral)[_-]?(api)?[_-]?key\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]"""),
            re.compile(r"""['"]sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}['"]"""),
            re.compile(r"""['"]hf_[A-Za-z0-9]{20,}['"]"""),
            re.compile(r"""['"]AIza[0-9A-Za-z_\-]{35}['"]"""),
        ],
    },
    {
        "id": "AI-AGT-002",
        "name": "ExcessiveAgentAgencyOrWildcardPermissions",
        "severity": "HIGH",
        "cvss_score": "8.8",
        "framework": "OWASP LLM06 (Excessive Agency)",
        "short_description": "AI Agent configured with excessive permissions or unrestricted execution",
        "full_description": (
            "Autonomous AI Agents granted unrestricted code/shell execution or wildcard ('*') permissions "
            "violate least privilege and can lead to arbitrary command execution or unauthorized lateral movement. "
            "Restrict tool scopes explicitly and enforce human-in-the-loop approval for high-impact actions."
        ),
        "patterns": [
            re.compile(r"""(?i)['"]?(allow_code_execution|allow_shell|unrestricted_execution|auto_approve)['"]?\s*[:=]\s*(True|true|['"]true['"])"""),
            re.compile(r"""(?i)['"]?(permissions|allowed_tools|scopes)['"]?\s*[:=]\s*['"]\*['"]"""),
            re.compile(r"""(?i)(ShellTool|BashProcess|PythonREPLTool)\s*\("""),
        ],
    },
    {
        "id": "AI-PRM-003",
        "name": "DirectPromptInjectionInterpolation",
        "severity": "MEDIUM",
        "cvss_score": "6.5",
        "framework": "OWASP LLM01 (Prompt Injection)",
        "short_description": "Direct external variable interpolation inside System Prompt",
        "full_description": (
            "Interpolating untrusted user or external variables directly inside system prompts blurs the boundary "
            "between privileged instructions and user data, enabling prompt injection attacks. "
            "Keep system instructions static and pass external input in isolated user/context message roles."
        ),
        "patterns": [
            re.compile(r"""(?i)(system_prompt|system_message|instructions)\s*=\s*f['"].*\{.*\}.*['"]"""),
            re.compile(r"""(?i)(system_prompt|system_message|instructions)\s*=\s*.*(\.format\(|\+\s*[a-zA-Z_][a-zA-Z0-9_]*)"""),
        ],
    },
    {
        "id": "AI-MCP-004",
        "name": "InsecureUnencryptedMCPEndpoint",
        "severity": "MEDIUM",
        "cvss_score": "5.3",
        "framework": "OWASP LLM07 / MCP Security",
        "short_description": "MCP server or AI tool endpoint communicating over unencrypted HTTP",
        "full_description": (
            "Model Context Protocol (MCP) servers and external agent tool connectors configured over plain HTTP "
            "expose sensitive prompts, context payloads, and tokens to interception or tampering in transit. "
            "Enforce HTTPS (TLS 1.2+) and strong service-to-service authentication."
        ),
        "patterns": [
            re.compile(r"""(?i)(mcp_server|mcp_url|mcp_endpoint|tool_endpoint|agent_endpoint)\s*[:=]\s*['"]http://[^'"]+['"]"""),
            re.compile(r"""(?i)['"]url['"]\s*:\s*['"]http://[^'"]*mcp[^'"]*['"]"""),
        ],
    },
]


def iter_target_files(target_path: Path) -> List[Path]:
    if target_path.is_file():
        return [target_path]

    files: List[Path] = []
    for root, dirs, filenames in os.walk(target_path):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for fname in filenames:
            fpath = Path(root) / fname
            if fpath.suffix.lower() in SUPPORTED_EXTENSIONS or fname.startswith(".env"):
                files.append(fpath)
    return sorted(files)


def scan_file(file_path: Path, base_dir: Path) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    rel_path = file_path.as_posix()
    try:
        rel_path = file_path.relative_to(base_dir).as_posix()
    except ValueError:
        pass

    for line_num, line in enumerate(content.splitlines(), start=1):
        # Audit-trail inline suppression support
        if "# nosec" in line or "// nosec" in line:
            continue

        for rule in RULES:
            for pattern in rule["patterns"]:
                if pattern.search(line):
                    findings.append({
                        "rule_id": rule["id"],
                        "rule_name": rule["name"],
                        "severity": rule["severity"],
                        "sarif_level": SEVERITY_TO_SARIF_LEVEL[rule["severity"]],
                        "cvss_score": rule["cvss_score"],
                        "framework": rule["framework"],
                        "message": rule["short_description"],
                        "file": rel_path,
                        "line": line_num,
                        "snippet": line.strip()[:160],
                    })
                    break
    return findings


def build_sarif(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    sarif_rules = []
    for r in RULES:
        sarif_rules.append({
            "id": r["id"],
            "name": r["name"],
            "shortDescription": {"text": r["short_description"]},
            "fullDescription": {"text": r["full_description"]},
            "defaultConfiguration": {
                "level": SEVERITY_TO_SARIF_LEVEL[r["severity"]]
            },
            "properties": {
                "tags": ["security", "ai-security", "nhi", "owasp-llm", r["severity"].lower()],
                "precision": "high",
                "security-severity": r["cvss_score"],
                "risk-severity": r["severity"],
                "framework": r["framework"],
            },
        })

    sarif_results = []
    for f in findings:
        sarif_results.append({
            "ruleId": f["rule_id"],
            "level": f["sarif_level"],
            "message": {
                "text": f"[{f['severity']}] {f['message']} ({f['framework']})"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["file"]},
                        "region": {"startLine": f["line"]},
                    }
                }
            ],
            "properties": {
                "severity": f["severity"],
                "cvss_score": f["cvss_score"],
                "framework": f["framework"],
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentic-sec-gate",
                        "version": VERSION,
                        "informationUri": "https://github.com/ldeeloy-cyber/agentic-sec-gate",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def parse_fail_severities(raw_value: str) -> set:
    if not raw_value:
        return set()
    return {item.strip().upper() for item in raw_value.split(",") if item.strip()}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="agentic-sec-gate — CI/CD & NHI Security Gate for AI Agents and LLMs"
    )
    parser.add_argument("--path", default=".", help="Target file or directory to scan (default: .)")
    parser.add_argument("--sarif", default=None, help="Output file path for SARIF 2.1.0 report")
    parser.add_argument(
        "--fail-on",
        default=None,
        help="Comma-separated severities that block the pipeline (e.g. CRITICAL,HIGH)",
    )
    parser.add_argument(
        "--fail-on-error",
        action="store_true",
        help="Backward-compatible flag: blocks on CRITICAL and HIGH findings",
    )
    args = parser.parse_args()

    target = Path(args.path).resolve()
    if not target.exists():
        print(f"[agentic-sec-gate] Error: target path '{args.path}' does not exist.", file=sys.stderr)
        return 2

    base_dir = target if target.is_dir() else target.parent
    files = iter_target_files(target)

    all_findings: List[Dict[str, Any]] = []
    for fpath in files:
        all_findings.extend(scan_file(fpath, base_dir))

    # Summary counts by industry severity
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in all_findings:
        sev = item["severity"]
        counts[sev] = counts.get(sev, 0) + 1

    print(
        f"[agentic-sec-gate v{VERSION}] Scanned {len(files)} file(s) | "
        f"Total findings: {len(all_findings)} "
        f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
    )

    for f in all_findings:
        print(
            f" - [{f['severity']}] {f['rule_id']} ({f['framework']}) -> "
            f"{f['file']}:{f['line']} | {f['message']}"
        )

    if args.sarif:
        sarif_path = Path(args.sarif)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_payload = build_sarif(all_findings)
        sarif_path.write_text(json.dumps(sarif_payload, indent=2), encoding="utf-8")
        print(f"[agentic-sec-gate] SARIF 2.1.0 report written to: {args.sarif}")

    blocking_severities = set()
    if args.fail_on:
        blocking_severities.update(parse_fail_severities(args.fail_on))
    if args.fail_on_error:
        blocking_severities.update(DEFAULT_FAIL_SEVERITIES)

    if blocking_severities:
        blocked_items = [f for f in all_findings if f["severity"] in blocking_severities]
        if blocked_items:
            print(
                f"[BLOCKED] {len(blocked_items)} finding(s) matched blocking severities "
                f"({', '.join(sorted(blocking_severities))})."
            )
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
