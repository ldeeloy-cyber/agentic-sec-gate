"""Configuration, path and Git trust boundaries."""
import os
import subprocess
from pathlib import Path

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


class GateError(Exception):
    """A scan cannot be completed reliably."""


def parse_severities(value):
    items = {part.strip().upper() for part in value.split(",") if part.strip()}
    if not items or items - SEVERITIES:
        raise GateError("Invalid blocking severity list")
    return items


def load_config(path, rule_ids):
    default = {"fail_on": [], "ignore_paths": [], "rules": {}}
    if not path.exists():
        return default
    try:
        import yaml
    except ImportError as exc:
        raise GateError("Install requirements.txt to read YAML configuration") from exc

    class UniqueLoader(yaml.SafeLoader):
        pass

    def unique_mapping(loader, node, deep=False):
        loader.flatten_mapping(node)
        out = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in out:
                raise GateError("Duplicate or non-string configuration key")
            out[key] = loader.construct_object(value_node, deep=deep)
        return out

    UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)
    try:
        if path.stat().st_size > 2_000_000:
            raise GateError("Configuration exceeds size limit")
        cfg = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueLoader)
    except (OSError, UnicodeError, yaml.YAMLError, RecursionError) as exc:
        raise GateError("Unable to parse configuration") from exc
    if not isinstance(cfg, dict) or set(cfg) - set(default):
        raise GateError("Invalid configuration schema")
    cfg = {**default, **cfg}
    if not isinstance(cfg["fail_on"], list) or any(
        not isinstance(s, str) or s.upper() not in SEVERITIES for s in cfg["fail_on"]
    ):
        raise GateError("Invalid fail_on")
    if not isinstance(cfg["ignore_paths"], list):
        raise GateError("Invalid ignore_paths")
    for p in cfg["ignore_paths"]:
        if (not isinstance(p, str) or not p.strip() or p.startswith("/")
                or "\\" in p or ":" in p or any(x in (".", "..") for x in p.split("/"))):
            raise GateError("Invalid ignore path")
    if not isinstance(cfg["rules"], dict):
        raise GateError("Invalid rules")
    for name, override in cfg["rules"].items():
        if name not in rule_ids or not isinstance(override, dict) or set(override) - {"enabled", "severity"}:
            raise GateError("Unknown rule or invalid override")
        if "enabled" in override and type(override["enabled"]) is not bool:
            raise GateError("Invalid enabled flag")
        if "severity" in override and (
            not isinstance(override["severity"], str) or override["severity"].upper() not in SEVERITIES
        ):
            raise GateError("Invalid rule severity")
    return cfg


def git(root, *args):
    try:
        result = subprocess.run(["git", *args], cwd=root, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GateError("Git operation failed") from exc
    if result.returncode:
        raise GateError("Git operation failed; verify refs and checkout history")
    return result.stdout


def commit(root, ref):
    return git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode("ascii").strip()


def safe_path(path, root):
    root = root.resolve()
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
        lexical = Path(os.path.abspath(path))
        relative = lexical.relative_to(root)
        if any(ord(c) < 32 or ord(c) == 127 for c in relative.as_posix()):
            raise GateError("Control characters in scan path")
        cursor = root
        for part in relative.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise GateError("Symbolic links are not scanned")
    except (OSError, RuntimeError, ValueError) as exc:
        raise GateError("Invalid or out-of-repository scan path") from exc
    return resolved


def diff_files(root, base, head):
    if not base or not head:
        raise GateError("--diff-only requires --base-ref and --head-ref")
    a, b = commit(root, base), commit(root, head)
    if commit(root, "HEAD") != b:
        raise GateError("Checked-out commit does not match --head-ref")
    if git(root, "status", "--porcelain", "--untracked-files=no"):
        raise GateError("Incremental scan requires a clean tracked working tree")
    raw = git(root, "diff", "--name-only", "-z", "--diff-filter=ACMRT", a + "..." + b, "--")
    paths = []
    for item in raw.split(b"\0"):
        if item:
            path = root / os.fsdecode(item)
            safe_path(path, root)
            if not path.is_file():
                raise GateError("Changed path is not a regular file")
            paths.append(path)
    return sorted(set(paths))
