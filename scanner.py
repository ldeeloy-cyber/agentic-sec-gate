#!/usr/bin/env python3
"""
agentic-sec-gate (v2.0.0) — CI/CD & Non-Human Identity (NHI) Security Gate for AI Agents & LLMs.
Zero external dependencies required (Python standard library only).
- .agentic-sec.yml repository configuration & --diff-only incremental scanning via Git.
- Python AST taint tracking for prompt injection & excessive agent agency sinks.
- MCP/RAG manifest security checks (AI-MCP-005, AI-RAG-006) & --ai-bom inventory export.
"""

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Any, Set, Optional, Tuple

VERSION = "2.0.0"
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

TAINT_SOURCE_NAMES = {
    "user_message", "user_input", "event_payload", "payload",
    "prompt", "query", "request_data", "body", "message", "text"
}

TAINT_SOURCE_CALLS = {
    "input", "get", "getenv"
}

PROMPT_SINKS = {
    "system_prompt", "system_message", "instructions"
}

AGENT_TOOL_SINKS = {
    "ShellTool", "BashProcess", "PythonREPLTool"
}

MODEL_REGEX = re.compile(
    r"""\b(?:gpt-4o(?:-mini)?|gpt-4(?:-turbo)?|gpt-3\.5-turbo|o[134](?:-mini)?|claude-(?:3(?:[-.]5|[-.]7)?|4)(?:-(?:sonnet|opus|haiku))?|gemini-(?:1\.5|2\.0|2\.5)(?:-(?:pro|flash))?|llama-?3(?:\.[123])?-\d+b|mistral-(?:large|medium|small|nemo)|qwen-?(?:2\.5|3)-\d+b|deepseek-(?:chat|coder|r1))\b""",
    re.IGNORECASE,
)

MCP_ENDPOINT_REGEX = re.compile(
    r"""https?://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._/?=&%-]*)?""",
)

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
    {
        "id": "AI-MCP-005",
        "name": "UnpinnedMCPServerOrWildcardBind",
        "severity": "HIGH",
        "cvss_score": "8.1",
        "framework": "OWASP LLM07 / MCP Supply Chain",
        "short_description": "MCP server command unpinned or bound to all interfaces (0.0.0.0)",
        "full_description": (
            "Running MCP servers via unpinned package runners (e.g., npx/uvx without a pinned version) or binding "
            "MCP/agent listeners to 0.0.0.0 increases supply-chain and unintended exposure risks. "
            "Pin exact versions/digests and bind internal listeners to loopback or private interfaces."
        ),
        "patterns": [
            re.compile(r"""(?i)['"]?(npx|uvx)['"]?\s*,?\s*['"]?-y['"]?\s*,?\s*['"]?(?:@modelcontextprotocol/[^\s'"]+|@?mcp-[a-z0-9_-]+)['"]?(?!@[\d.]+)"""),
            re.compile(r"""(?i)(mcp|server|host|bind).*0\.0\.0\.0"""),
        ],
    },
    {
        "id": "AI-RAG-006",
        "name": "InsecureVectorStoreOrRAGConnector",
        "severity": "HIGH",
        "cvss_score": "7.5",
        "framework": "OWASP LLM08 / Vector & Embedding Stores",
        "short_description": "Vector database or RAG store configured over unencrypted HTTP or missing auth",
        "full_description": (
            "Vector stores and retrieval connectors (Pinecone, Qdrant, Weaviate, Chroma, pgvector) exposed over "
            "unencrypted http:// or configured with unauthenticated access risk exposing proprietary embeddings and RAG context. "
            "Enforce HTTPS/TLS and explicit authentication credentials."
        ),
        "patterns": [
            re.compile(r"""(?i)(pinecone|qdrant|weaviate|chroma|pgvector|vector_db|vector_store).{0,80}http://"""),
            re.compile(r"""(?i)(qdrant|weaviate|chroma).{0,60}(allow_anonymous\s*[:=]\s*True|auth\s*[:=]\s*None)"""),
        ],
    },
]


def _parse_simple_yaml(raw_text: str) -> Dict[str, Any]:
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
            section = key if key in ("fail_on", "ignore_paths", "rules") else None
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
            try:
                base_dir = target_path.resolve() if target_path.is_dir() else target_path.parent.resolve()
                rel = fpath.resolve().relative_to(base_dir).as_posix()
            except ValueError:
                rel = fpath.as_posix()

        parts = set(rel.split("/"))
        if parts & IGNORED_DIRS:
            continue
        if is_ignored_path(rel, ignore_paths):
            continue
        filtered.append(fpath)

    return sorted(set(filtered))


def _expr_uses_taint(node: Optional[ast.AST], tainted: Set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return node.id in tainted or node.id.lower() in TAINT_SOURCE_NAMES
    if isinstance(node, ast.JoinedStr):
        return any(_expr_uses_taint(v, tainted) for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return _expr_uses_taint(node.value, tainted)
    if isinstance(node, ast.BinOp):
        return _expr_uses_taint(node.left, tainted) or _expr_uses_taint(node.right, tainted)
    if isinstance(node, ast.Attribute):
        return _expr_uses_taint(node.value, tainted)
    if isinstance(node, ast.Subscript):
        return _expr_uses_taint(node.value, tainted) or _expr_uses_taint(node.slice, tainted)
    if isinstance(node, ast.Call):
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        if func_name in TAINT_SOURCE_CALLS:
            return True
        if _expr_uses_taint(node.func, tainted):
            return True
        return any(_expr_uses_taint(arg, tainted) for arg in node.args) or any(
            _expr_uses_taint(kw.value, tainted) for kw in node.keywords
        )
    return any(_expr_uses_taint(child, tainted) for child in ast.iter_child_nodes(node))


def _extract_target_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: List[str] = []
        for elt in target.elts:
            names.extend(_extract_target_names(elt))
        return names
    return []


def _scan_python_ast(
    content: str,
    rel_path: str,
    lines: List[str],
    rules_by_id: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    ast_findings: List[Dict[str, Any]] = []
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return ast_findings

    def add_finding(rule_id: str, lineno: int) -> None:
        rule = rules_by_id.get(rule_id)
        if not rule or lineno < 1 or lineno > len(lines):
            return
        line_text = lines[lineno - 1]
        if "# nosec" in line_text or "// nosec" in line_text:
            return
        ast_findings.append({
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "severity": rule["severity"],
            "sarif_level": SEVERITY_TO_SARIF_LEVEL[rule["severity"]],
            "cvss_score": rule["cvss_score"],
            "framework": rule["framework"],
            "message": rule["short_description"],
            "file": rel_path,
            "line": lineno,
            "snippet": line_text.strip()[:160],
        })

    def analyze_body(stmts: List[ast.stmt], initial_taint: Set[str]) -> None:
        tainted: Set[str] = set(initial_taint)
        for stmt in stmts:
            lineno = getattr(stmt, "lineno", 1)

            if isinstance(stmt, ast.Assign):
                rhs_tainted = _expr_uses_taint(stmt.value, tainted)
                for tgt in stmt.targets:
                    t_names = _extract_target_names(tgt)
                    for t_name in t_names:
                        if t_name.lower() in PROMPT_SINKS and rhs_tainted:
                            add_finding("AI-PRM-003", lineno)
                        if rhs_tainted:
                            tainted.add(t_name)
                        elif t_name in tainted:
                            tainted.discard(t_name)

            elif isinstance(stmt, ast.AnnAssign):
                rhs_tainted = _expr_uses_taint(stmt.value, tainted)
                t_names = _extract_target_names(stmt.target)
                for t_name in t_names:
                    if t_name.lower() in PROMPT_SINKS and rhs_tainted:
                        add_finding("AI-PRM-003", lineno)
                    if rhs_tainted:
                        tainted.add(t_name)

            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                t_name = stmt.target.id
                rhs_tainted = _expr_uses_taint(stmt.value, tainted)
                if t_name.lower() in PROMPT_SINKS and rhs_tainted:
                    add_finding("AI-PRM-003", lineno)
                if rhs_tainted or t_name in tainted:
                    tainted.add(t_name)

            for sub_node in ast.walk(stmt):
                if isinstance(sub_node, ast.Call):
                    callee = ""
                    if isinstance(sub_node.func, ast.Name):
                        callee = sub_node.func.id
                    elif isinstance(sub_node.func, ast.Attribute):
                        callee = sub_node.func.attr
                    if callee in AGENT_TOOL_SINKS:
                        add_finding("AI-AGT-002", getattr(sub_node, "lineno", lineno))

            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_taint = set(tainted)
                for arg in stmt.args.args + stmt.args.kwonlyargs:
                    if arg.arg.lower() in TAINT_SOURCE_NAMES:
                        fn_taint.add(arg.arg)
                analyze_body(stmt.body, fn_taint)
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                analyze_body(stmt.body, set(tainted))
                if getattr(stmt, "orelse", None):
                    analyze_body(stmt.orelse, set(tainted))
            elif isinstance(stmt, ast.With):
                analyze_body(stmt.body, set(tainted))
            elif isinstance(stmt, ast.Try):
                analyze_body(stmt.body, set(tainted))
                for handler in stmt.handlers:
                    analyze_body(handler.body, set(tainted))
                if stmt.orelse:
                    analyze_body(stmt.orelse, set(tainted))
                if stmt.finalbody:
                    analyze_body(stmt.finalbody, set(tainted))

    analyze_body(tree.body, set())
    return ast_findings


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

    lines = content.splitlines()
    seen: Set[Tuple[str, str, int]] = set()

    for line_num, line in enumerate(lines, start=1):
        if "# nosec" in line or "// nosec" in line:
            continue

        for rule in active_rules:
            for pattern in rule["patterns"]:
                if pattern.search(line):
                    key = (rule["id"], rel_path, line_num)
                    if key not in seen:
                        seen.add(key)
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

    if file_path.suffix.lower() == ".py":
        rules_by_id = {r["id"]: r for r in active_rules}
        for ast_item in _scan_python_ast(content, rel_path, lines, rules_by_id):
            key = (ast_item["rule_id"], ast_item["file"], ast_item["line"])
            if key not in seen:
                seen.add(key)
                findings.append(ast_item)

    findings.sort(key=lambda x: (x["file"], x["line"], x["rule_id"]))
    return findings


def build_ai_bom(
    scanned_files: List[Path],
    repo_root: Path,
    findings: List[Dict[str, Any]],
    gate_status: str = "PASSED",
) -> Dict[str, Any]:
    models_found: Set[str] = set()
    endpoints_found: Set[str] = set()
    files_rel: List[str] = []

    for fpath in scanned_files:
        try:
            rel = fpath.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            rel = fpath.as_posix()
        files_rel.append(rel)

        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for m in MODEL_REGEX.findall(text):
            models_found.add(m.lower())

        for ep in MCP_ENDPOINT_REGEX.findall(text):
            low = ep.lower()
            if any(k in low for k in ("mcp", "openai", "anthropic", "qdrant", "weaviate", "pinecone", "chroma")):
                endpoints_found.add(ep.rstrip("\",');"))

    by_severity: Dict[str, int] = {}
    for f in findings:
        sev = f["severity"]
        by_severity[sev] = by_severity.get(sev, 0) + 1

    return {
        "schema_version": "1.1",
        "tool": "agentic-sec-gate",
        "tool_version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "gate_status": gate_status,
        "scanned_files_count": len(files_rel),
        "scanned_files": files_rel,
        "ai_models": sorted(models_found),
        "ai_and_mcp_endpoints": sorted(endpoints_found),
        "findings_summary": {
            "total": len(findings),
            "by_severity": by_severity,
            "by_rule": {
                r_id: sum(1 for f in findings if f["rule_id"] == r_id)
                for r_id in sorted({f["rule_id"] for f in findings})
            },
        },
    }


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
    parser.add_argument("--ai-bom", default=None, help="Output file path for AI Bill of Materials (JSON)")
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

    blocking_severities: Set[str] = set()
    if args.fail_on:
        blocking_severities.update(parse_fail_severities(args.fail_on))
    elif config.get("fail_on"):
        for item in config["fail_on"]:
            blocking_severities.update(parse_fail_severities(str(item)))

    if args.fail_on_error:
        blocking_severities.update(DEFAULT_FAIL_SEVERITIES)

    blocked_items = (
        [f for f in all_findings if f["severity"] in blocking_severities]
        if blocking_severities
        else []
    )
    gate_status = "BLOCKED" if blocked_items else "PASSED"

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

    if args.ai_bom:
        bom_path = Path(args.ai_bom)
        bom_path.parent.mkdir(parents=True, exist_ok=True)
        bom_payload = build_ai_bom(files, repo_root, all_findings, gate_status=gate_status)
        bom_path.write_text(json.dumps(bom_payload, indent=2), encoding="utf-8")
        print(f"[agentic-sec-gate] AI-BOM inventory written to: {args.ai_bom}")

    if blocked_items:
        print(
            f"[BLOCKED] {len(blocked_items)} finding(s) matched blocking severities "
            f"({', '.join(sorted(blocking_severities))})."
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
