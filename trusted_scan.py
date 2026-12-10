"""Scan Git blobs with trusted scanner/policy, never check out or execute candidate code."""
import argparse
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path, PurePosixPath

from gate_core import GateError, git, commit
from scanner import (SUPPORTED_EXTENSIONS, IGNORED_DIRS, build_active_rules, load_config,
                     scan_file, is_ignored_path)
from governance import read_json
from exceptions import validate_exceptions, partition

SAFE_SHA = re.compile(r"^[0-9a-f]{40}$")
PROTECTED = {".agentic-sec.yml", "scanner.py", "gate_core.py", "detection.py",
             "governance.py", "runtime_guard.py", "trusted_scan.py", "exceptions.py",
             "requirements.txt", "pyproject.toml", ".gitignore", "llm_controls.py", "providers.py",
             "dashboard.py", "remediation.py", "governance_cli.py"}


def paths_from_git(root, base, head):
    if not (SAFE_SHA.fullmatch(base) and SAFE_SHA.fullmatch(head)):
        raise GateError("Expected full Git commit SHAs")
    a, b = commit(root, base), commit(root, head)
    changes = git(root, "diff", "--name-only", "-z", "--no-renames", "--diff-filter=ACMRTD", a + "..." + b, "--")
    items = [os.fsdecode(p) for p in changes.split(b"\0") if p]
    if len(items) > 2000:
        raise GateError("Too many changed paths")
    return items


def scan_commit(root, base, head, policy, exceptions=None):
    root = Path(root).resolve()
    files = paths_from_git(root, base, head)
    findings, sensitive = [], []
    scanned = 0
    rules = build_active_rules(policy.get("rules", {}))
    total_bytes = 0
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        for name in files:
            path = PurePosixPath(name)
            if (path.is_absolute() or any(p in ("..", ".git") for p in path.parts)
                    or len(name) > 512 or "\\" in name or any(ord(c) < 32 or ord(c) == 127 for c in name)):
                raise GateError("Invalid changed path")
            if name in PROTECTED or name.startswith((".github/", "admin/", "tests/")):
                sensitive.append(name)
            # Git tree lookup uses a literal pathspec; no candidate checkout.
            raw = git(root, "--literal-pathspecs", "ls-tree", "-z", head, "--", name)
            if not raw:
                continue  # deletion
            entries = [e for e in raw.split(b"\0") if e]
            if len(entries) != 1:
                raise GateError("Unexpected Git tree entry")
            meta, _, actual = entries[0].partition(b"\t")
            mode, kind, oid = meta.decode("ascii").split()
            if os.fsdecode(actual) != name or kind != "blob" or mode not in ("100644", "100755"):
                raise GateError("Unsupported Git entry (symlink, submodule or directory)")
            if path.suffix.lower() not in SUPPORTED_EXTENSIONS and not path.name.startswith(".env"):
                continue
            if set(path.parts) & IGNORED_DIRS or name == ".agentic-sec.yml" or is_ignored_path(name, policy.get("ignore_paths", [])):
                continue
            size = int(git(root, "cat-file", "-s", oid).strip())
            total_bytes += size
            if size > 5*1024*1024 or total_bytes > 20*1024*1024:
                raise GateError("Changed content exceeds scan budget")
            content = git(root, "cat-file", "blob", oid)
            target = scratch.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            findings.extend({**f, "file_sha256": digest} for f in scan_file(target, scratch, rules))
            scanned += 1
    active, suppressed = partition(findings, exceptions or {})
    blocking = {"HIGH", "CRITICAL"} | {s.upper() for s in policy.get("fail_on", [])}
    return {"status": "BLOCKED" if any(f["severity"] in blocking for f in active) else "PASSED",
            "scanned": scanned, "changed": len(files), "sensitive_changes": sensitive,
            "findings": active, "approved_exceptions": suppressed}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--base-ref", required=True)
    parser.add_argument("--head-ref", required=True)
    parser.add_argument("--policy", required=True, help="Trusted configuration, never candidate policy")
    parser.add_argument("--exceptions", help="Trusted exception records")
    args = parser.parse_args()
    try:
        policy = load_config(Path(args.policy))
        if not Path(args.policy).is_file():
            raise GateError("Trusted policy missing")
        exceptions = validate_exceptions(read_json(args.exceptions)) if args.exceptions else {}
        result = scan_commit(args.repo, args.base_ref, args.head_ref, policy, exceptions)
        print(json.dumps(result, indent=2))
        return 1 if result["status"] == "BLOCKED" else 0
    except (GateError, OSError, ValueError, UnicodeError, RecursionError):
        print(json.dumps({"status": "INCOMPLETE", "reason": "trusted scan failed"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
