"""Opt-in read-only identity metadata clients, never secret-value APIs.

The operator supplies an HTTPS origin and pre-issued least-privilege credential.
The clients deliberately return only a minimal metadata projection.
"""
import json
import re
import ssl
from urllib.parse import quote
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler
from urllib.error import URLError

from gate_core import GateError
from governance import origin, require, unique_object

ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise GateError("Provider redirects are not allowed")


def safe_id(value):
    require(isinstance(value, str) and ID.fullmatch(value) and
            all(p not in ("", ".", "..") for p in value.split("/")), "Invalid provider identifier")
    return value


def safe_token(token):
    require(isinstance(token, str) and 1 <= len(token) <= 16384 and token.isascii() and
            all(33 <= ord(c) <= 126 and c not in '"\\' for c in token), "Invalid provider credential")
    return token


def https_json(url, headers, *, ca_file=None):
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ctx))
    req = Request(url, headers={"Accept":"application/json", **headers}, method="GET")
    try:
        with opener.open(req, timeout=8) as response:
            raw = response.read(1_000_001)
            require(len(raw) <= 1_000_000, "Provider response too large")
            return json.loads(raw, object_pairs_hook=unique_object)
    except (URLError, OSError, ValueError, RecursionError) as exc:
        raise GateError("Identity metadata request failed") from exc


def vault_entity(base, entity_id, token, transport=https_json):
    eid = safe_id(entity_id)
    require("/" not in eid, "Vault entity ID cannot include path separators")
    data = transport(origin(base) + "/v1/identity/entity/id/" + quote(eid, safe=""),
                     {"X-Vault-Token":safe_token(token)})
    require(isinstance(data, dict) and isinstance(data.get("data"), dict), "Invalid Vault response")
    row = data["data"]
    require(row.get("id") == eid and type(row.get("disabled")) is bool, "Vault identity mismatch")
    policies = row.get("policies")
    require(isinstance(policies, list) and len(policies) <= 1000, "Invalid Vault policies")
    return {"provider":"vault","id":eid,"disabled":row["disabled"],
            "policy_names":[safe_id(x) for x in policies],
            "effective_permissions":"not_evaluated","credential_expiry":"unknown"}


def conjur_host(base, account, host_id, encoded_token, transport=https_json):
    account, host_id = safe_id(account), safe_id(host_id)
    require("/" not in account and ":" not in account, "Invalid Conjur account")
    data = transport(origin(base) + "/resources/" + quote(account,safe="") + "/host/" + quote(host_id,safe=""),
                     {"Authorization":'Token token="' + safe_token(encoded_token) + '"'})
    expected = account + ":host:" + host_id
    require(isinstance(data, dict) and data.get("id") == expected, "Conjur host mismatch")
    return {"provider":"conjur","id":expected,"effective_permissions":"not_evaluated",
            "credential_expiry":"unknown"}
