"""Offline, deterministic NHI and MCP governance; no secret retrieval."""
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from gate_core import GateError

IDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
PROVIDERS = {"conjur", "vault", "aws", "azure", "gcp", "spiffe", "local"}


def require(condition, message):
    if not condition:
        raise GateError(message)


def identifier(value):
    require(isinstance(value, str) and IDENT.fullmatch(value), "Invalid identifier")
    return value


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "Duplicate JSON field")
        out[key] = value
    return out


def read_json(path):
    try:
        require(Path(path).stat().st_size <= 2_000_000, "Manifest too large")
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object,
                          parse_constant=lambda _: (_ for _ in ()).throw(GateError("Invalid number")))
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        raise GateError("Invalid manifest") from exc


def fields(obj, required, optional=()):
    require(isinstance(obj, dict) and set(required) <= set(obj) <= set(required) | set(optional),
            "Invalid manifest fields")


def ids(values):
    require(isinstance(values, list) and len(values) <= 1000, "Invalid identifier list")
    result = [identifier(v) for v in values]
    require(len(set(result)) == len(result), "Duplicate identifier")
    return result


def index(items, required, optional=()):
    require(isinstance(items, list) and len(items) <= 1000, "Invalid inventory collection")
    result = {}
    for item in items:
        fields(item, required, optional)
        key = identifier(item["id"])
        require(key not in result, "Duplicate inventory identifier")
        result[key] = item
    return result


def expiry(value):
    try:
        require(isinstance(value, str), "Invalid expiry")
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        require(parsed.tzinfo is not None, "Expiry requires timezone")
        return parsed.astimezone(timezone.utc)
    except ValueError as exc:
        raise GateError("Invalid expiry") from exc


def origin(value):
    try:
        require(isinstance(value, str) and len(value) <= 2048, "Invalid endpoint")
        u = urlsplit(value)
        require(u.scheme == "https" and u.hostname and u.username is None and u.password is None
                and not u.query and not u.fragment and u.path in ("", "/"), "Endpoint must be HTTPS origin")
        port = u.port
        host = u.hostname
        require(host.isascii() and not any(c.isspace() for c in host), "Invalid hostname")
        return "https://" + (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    except ValueError as exc:
        raise GateError("Invalid endpoint") from exc


def digest_description(description):
    require(isinstance(description, str) and len(description) <= 8192, "Invalid description")
    return "sha256:" + hashlib.sha256(description.encode()).hexdigest()


def assess(manifest, registry, now=None):
    now = now or datetime.now(timezone.utc)
    fields(manifest, {"schema_version", "agents", "identities", "tools"})
    fields(registry, {"schema_version", "tools"})
    require(type(manifest["schema_version"]) is int and type(registry["schema_version"]) is int and
            manifest["schema_version"] == registry["schema_version"] == 1, "Unsupported schema")
    agents = index(manifest["agents"], {"id", "owner", "identity", "tools", "permissions"})
    identities = index(manifest["identities"], {"id", "provider", "owner", "expires_at", "permissions"})
    tools = index(manifest["tools"], {"id", "version", "digest", "endpoint", "description", "permissions"})
    approved = index(registry["tools"], {"id", "owner", "version", "digest", "endpoint",
                                         "description_digest", "permissions"})
    findings = []
    def flag(rule, subject, severity):
        findings.append({"rule_id": rule, "subject": subject, "severity": severity})
    for key, item in identities.items():
        identifier(item["owner"])
        require(isinstance(item["provider"], str) and item["provider"] in PROVIDERS, "Unknown identity provider")
        perms = ids(item["permissions"])
        if expiry(item["expires_at"]) <= now:
            flag("NHI-EXPIRED", key, "HIGH")
        if not perms:
            flag("NHI-NO-SCOPE", key, "MEDIUM")
    for key, item in approved.items():
        identifier(item["owner"])
        require(isinstance(item["version"], str) and VERSION.fullmatch(item["version"]), "Invalid approved version")
        for field in ("digest", "description_digest"):
            require(isinstance(item[field], str) and DIGEST.fullmatch(item[field]), "Invalid approved digest")
        origin(item["endpoint"])
        ids(item["permissions"])
    for key, tool in tools.items():
        require(isinstance(tool["version"], str) and VERSION.fullmatch(tool["version"]), "Invalid tool version")
        require(isinstance(tool["digest"], str) and DIGEST.fullmatch(tool["digest"]), "Invalid tool digest")
        endpoint = origin(tool["endpoint"])
        perms = ids(tool["permissions"])
        description_hash = digest_description(tool["description"])
        entry = approved.get(key)
        if entry is None:
            flag("MCP-UNAPPROVED", key, "HIGH")
        elif (entry["version"], entry["digest"], origin(entry["endpoint"]), entry["description_digest"],
              set(entry["permissions"])) != (tool["version"], tool["digest"], endpoint, description_hash, set(perms)):
            flag("MCP-DRIFT", key, "HIGH")
    graph = []
    for key, agent in agents.items():
        identifier(agent["owner"])
        identity = identifier(agent["identity"])
        require(identity in identities, "Unknown agent identity")
        permissions = set(ids(agent["permissions"]))
        identity_permissions = set(identities[identity]["permissions"])
        if not permissions <= identity_permissions:
            flag("NHI-ESCALATION", key, "HIGH")
        assigned = ids(agent["tools"])
        needed = set()
        graph.append({"from": key, "relation": "uses_identity", "to": identity})
        for tool in assigned:
            require(tool in tools, "Unknown agent tool")
            needed.update(tools[tool]["permissions"])
            graph.append({"from": key, "relation": "uses_tool", "to": tool})
        if not needed <= permissions:
            flag("NHI-TOOL-SCOPE", key, "HIGH")
        if identity_permissions - needed or permissions - needed:
            flag("NHI-EXCESS", key, "MEDIUM")
    counts = {level: sum(f["severity"] == level for f in findings) for level in ("HIGH", "MEDIUM")}
    return {"schema_version": 1, "agent_count": len(agents), "identity_count": len(identities),
            "tool_count": len(tools), "graph": graph, "findings": findings, "counts": counts,
            "risk_score": min(100, counts["HIGH"] * 25 + counts["MEDIUM"] * 10),
            "status": "BLOCKED" if counts["HIGH"] else "REVIEW" if findings else "PASSED"}


def cyclone_inventory(manifest, registry):
    """CycloneDX 1.6 core component/dependency subset; not a full ML-BOM attestation."""
    assess(manifest, registry)
    components, dependencies = [], []
    for kind, items, ctype in (("agent", manifest["agents"], "application"),
                               ("identity", manifest["identities"], "data"),
                               ("tool", manifest["tools"], "application")):
        for item in items:
            ref = kind + ":" + item["id"]
            component = {"type": ctype, "bom-ref": ref, "name": item["id"],
                         "properties": [{"name": "agentic:kind", "value": kind}]}
            if kind == "tool":
                component["version"] = item["version"]
                component["hashes"] = [{"alg": "SHA-256", "content": item["digest"][7:]}]
            components.append(component)
            if kind == "agent":
                dependencies.append({"ref": ref, "dependsOn": ["identity:" + item["identity"]] +
                                     ["tool:" + t for t in item["tools"]]})
            else:
                dependencies.append({"ref": ref, "dependsOn": []})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components, "dependencies": dependencies}


def provider_metadata(provider, records):
    """Normalize pre-exported metadata only. No live provider or vault connection."""
    require(provider in PROVIDERS, "Unknown provider")
    result = index(records, {"id", "owner", "expires_at", "permissions"})
    for item in result.values():
        identifier(item["owner"])
        expiry(item["expires_at"])
        ids(item["permissions"])
    return [{**item, "provider": provider} for item in result.values()]
