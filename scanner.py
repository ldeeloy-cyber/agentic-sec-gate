#!/usr/bin/env python3
"""
agentic-sec-gate (v2.0-dev) — CI/CD & Non-Human Identity (NHI) Security Gate for AI Agents & LLMs.
Zero external dependencies required (Python standard library only).
Supports .agentic-sec.yml configuration and --diff-only incremental scanning via Git.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Any, Set, Optional

VERSION = "2.0.0-dev"
CONFIG_FILENAME = ".agentic-sec.yml"

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".yaml", ".yml", ".json", ".env", ".toml", ".ini", ".cfg", ".sh"
}

IGNORED_DIRS = {
    ".git", ".github", ".venv", "venv", "env",
    "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", "dist", "build"
}

SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

DEFAULT_FAIL_SEVERITIES = {"CRITICAL", "HIGH"}

BASE_RULES: List[Dict[str, Any]] = [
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


def _parse_simple_yaml(raw_text: str) -> Dict[str, Any]:
    """Lightweight fallback YAML parser for simple lists and rule maps without external deps."""
    cfg: Dict[str, Any] = {"fail_on": [], "ignore_paths": [], "rules": {}}
    section: Optional[str] = None
    current_rule: Optional[str] = None

    for raw_line in raw_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0 and stripped.endswith(":"):
            key = stripped[:-1].strip()
            current_rule = None
            if key in ("fail_on", "ignore_paths", "rules"):
                section = key
            else:
                section = None
            continue

        if section in ("fail_on", "ignore_paths") and stripped.startswith("- "):
            val = stripped[2:].strip().strip("'\"")
            cfg[section].append(val)
        elif section == "rules":
            if indent == 2 and stripped.endswith(":"):
                current_rule = stripped[:-1].strip()
                cfg["rules"].setdefault(current_rule, {})
            elif current_rule and ":" in stripped:
                k, v = [part.strip().strip("'\"") for part in stripped.split(":", 1)]
                if v.lower() == "true":
                    parsed_v: Any = True
                elif v.lower() == "false":
                    parsed_v = False
                else:
                    parsed_v = v.upper() if k == "severity" else v
                cfg["rules"][current_rule][k] = parsed_v

    return cfg


def load_config(config_path: Path) -> Dict[str, Any]:
    default_cfg: Dict[str, Any] = {"fail_on": [], "ignore_paths": [], "rules": {}}
    if not config_path.exists():
        return default_cfg

    content = config_path.read_text(encoding="utf-8", errors="ignore")
    try:
        import yaml  # type: ignore
        loaded = yaml.safe_load(content)
        if isinstance(loaded, dict):
            return {
                "fail_on": loaded.get("fail_on") or [],
                "ignore_paths": loaded.get("ignore_paths") or [],
                "rules": loaded.get("rules") or {},
            }
    except Exception:
        pass

    return _parse_simple_yaml(content)


def build_active_rules(rule_overrides: Dict[str, Any]) -> List[Dict[str, Any]]:
    active: List[Dict[str, Any]] = []
    for base in BASE_RULES:
        rule_copy = dict(base)
        override = rule_overrides.get(base["id"])
        if isinstance(override, dict):
            if override.get("enabled") is False:
                continue
            sev_override = str(override.get("severity", "")).upper()
            if sev_override in SEVERITY_TO_SARIF_LEVEL:
                rule_copy["severity"] = sev_override
        active.append(rule_copy)
    return active


def is_ignored_path(rel_posix_path: str, ignore_paths: List[str]) -> bool:
    normalized = rel_posix_path.lstrip("./").rstrip("/")
    for raw_ign in ignore_paths:
        ign = str(raw_ign).replace("\\", "/").lstrip("./").rstrip("/")
        if not ign:
            continue
        if normalized == ign or normalized.startswith(ign + "/"):
            return True
    return False


def get_diff_files(repo_root: Path) -> List[Path]:
    """Returns modified/added file paths from Git diff, falling back gracefully if unavailable."""
    commands = [
        ["git", "diff", "--name-only", "--diff-filter=ACMR", "HEAD"],
        ["git", "diff", "--name-only", "--diff-filter=ACMR", "--cached"],
        ["git", "diff", "--name-only", "--diff-filter=ACMR", "HEAD~1", "HEAD"],
    ]
    for cmd in commands:
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
                if lines:
                    resolved = []
                    for rel in lines:
                        p = (repo_root / rel).resolve()
                        if p.is_file():
                            resolved.append(p)
                    return sorted(set(resolved))
        except OSError:
            continue
    return []


def iter_target_files(
    target_path: Path,
    repo_root: Path,
    ignore_paths: List[str],
    diff_only: bool = False,
) -> List[Path]:
    if diff_only:
        candidates = get_diff_files(repo_root)
    elif target_path.is_file():
        candidates = [target_path]
    else:
        candidates = []
        for root, dirs, filenames in os.walk(target_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for fname in filenames:
                candidates.append(Path(root) / fname)

    filtered: List[Path] = []
    for fpath in candidates:
        if fpath.name == CONFIG_FILENAME:
            continue
        if fpath.suffix.lower() not in SUPPORTED_EXTENSIONS and not fpath.name.startswith(".env"):
            continue
        try:
            rel = fpath.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            rel = fpath.as_posix()

        parts = set(rel.split("/"))
        if parts & IGNORED_DIRS:
            continue
        if is_ignored_path(rel, ignore_paths):
            continue
        filtered.append(fpath)

    return sorted(set(filtered))


def scan_file(file_path: Path, repo_root: Path, active_rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    try:
        rel_path = file_path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        rel_path = file_path.as_posix()

    for line_num, line in enumerate(content.splitlines(), start=1):
        if "# nosec" in line or "// nosec" in line:
            continue

        for rule in active_rules:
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


def build_sarif(findings: List[Dict[str, Any]], active_rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    sarif_rules = []
    for r in active_rules:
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


def parse_fail_severities(raw_value: str) -> Set[str]:
    if not raw_value:
        return set()
    return {item.strip().upper() for item in raw_value.split(",") if item.strip()}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="agentic-sec-gate — CI/CD & NHI Security Gate for AI Agents and LLMs"
    )
    parser.add_argument("--path", default=".", help="Target file or directory to scan (default: .)")
    parser.add_argument("--config", default=CONFIG_FILENAME, help="Path to .agentic-sec.yml config file")
    parser.add_argument("--sarif", default=None, help="Output file path for SARIF 2.1.0 report")
    parser.add_argument("--diff-only", action="store_true", help="Scan only files modified in Git diff")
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

    repo_root = Path.cwd().resolve()
    target = (repo_root / args.path).resolve() if not os.path.isabs(args.path) else Path(args.path).resolve()
    if not target.exists():
        print(f"[agentic-sec-gate] Error: target path '{args.path}' does not exist.", file=sys.stderr)
        return 2

    cfg_path = (repo_root / args.config).resolve() if not os.path.isabs(args.config) else Path(args.config).resolve()
    config = load_config(cfg_path)
    active_rules = build_active_rules(config.get("rules") or {})
    ignore_paths = config.get("ignore_paths") or []

    files = iter_target_files(target, repo_root, ignore_paths, diff_only=args.diff_only)

    all_findings: List[Dict[str, Any]] = []
    for fpath in files:
        all_findings.extend(scan_file(fpath, repo_root, active_rules))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in all_findings:
        sev = item["severity"]
        counts[sev] = counts.get(sev, 0) + 1

    mode_label = "diff-only" if args.diff_only else "full"
    print(
        f"[agentic-sec-gate v{VERSION} | mode={mode_label}] Scanned {len(files)} file(s) | "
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
        sarif_payload = build_sarif(all_findings, active_rules)
        sarif_path.write_text(json.dumps(sarif_payload, indent=2), encoding="utf-8")
        print(f"[agentic-sec-gate] SARIF 2.1.0 report written to: {args.sarif}")

    blocking_severities: Set[str] = set()
    if args.fail_on:
        blocking_severities.update(parse_fail_severities(args.fail_on))
    elif config.get("fail_on"):
        for item in config["fail_on"]:
            blocking_severities.update(parse_fail_severities(str(item)))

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
