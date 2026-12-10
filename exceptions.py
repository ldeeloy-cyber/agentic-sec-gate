"""Explicit, time-limited exception records from a trusted policy repository."""
import re
from pathlib import PurePosixPath
from datetime import datetime, timezone
from gate_core import GateError
from governance import fields, identifier, expiry, require

RULE = re.compile(r"^[A-Z][A-Z0-9-]{2,80}$")


def validate_exceptions(document, now=None):
    now = now or datetime.now(timezone.utc)
    fields(document, {"schema_version", "exceptions"})
    require(type(document["schema_version"]) is int and document["schema_version"] == 1, "Invalid exception version")
    entries = document["exceptions"]
    require(isinstance(entries, list) and len(entries) <= 1000, "Invalid exception list")
    result = {}
    for entry in entries:
        fields(entry, {"rule_id", "path", "line", "approved_by", "ticket", "reason", "expires_at", "file_sha256"})
        rule = entry["rule_id"]
        require(isinstance(rule, str) and RULE.fullmatch(rule), "Invalid exception rule")
        path = entry["path"]
        require(isinstance(path, str) and 0 < len(path) <= 512 and "\\" not in path and
                not path.startswith("/") and all(x not in ("", ".", "..") for x in path.split("/")) and
                not any(ord(c) < 32 for c in path), "Invalid exception path")
        require(type(entry["line"]) is int and entry["line"] >= 1, "Invalid exception line")
        identifier(entry["approved_by"])
        identifier(entry["ticket"])
        require(isinstance(entry["reason"], str) and 10 <= len(entry["reason"]) <= 500, "Invalid exception justification")
        until = expiry(entry["expires_at"])
        digest = entry["file_sha256"]
        require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), "Invalid exception content digest")
        key = (rule, path, entry["line"], digest)
        require(key not in result, "Duplicate exception")
        result[key] = {"active": until > now, "approved_by": entry["approved_by"], "ticket": entry["ticket"]}
    return result


def partition(findings, exceptions):
    active, suppressed = [], []
    for finding in findings:
        record = exceptions.get((finding["rule_id"], finding["file"], finding["line"], finding.get("file_sha256")))
        if record and record["active"]:
            suppressed.append({"rule_id": finding["rule_id"], "file": finding["file"],
                               "line": finding["line"], "approved_by": record["approved_by"],
                               "ticket": record["ticket"]})
        else:
            active.append(finding)
    return active, suppressed
