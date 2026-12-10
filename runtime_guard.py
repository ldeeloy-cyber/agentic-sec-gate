"""In-process, deny-by-default tool authorization reference implementation.

Only trusted application code registers local tool handlers. No shell, arbitrary URL,
dynamic imports, or real payments are supported by the included lab.
"""
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass

from gate_core import GateError
from governance import identifier, require
from llm_controls import bounded_json, output_guard, public_text


def token_hash(token):
    require(isinstance(token, str) and token.isascii() and 32 <= len(token) <= 512, "Invalid credential")
    return hashlib.sha256(token.encode()).digest()


def canonical(args):
    require(type(args) is dict and len(args) <= 20, "Invalid tool arguments")
    return bounded_json(args)


@dataclass(frozen=True)
class Tool:
    name: str
    scope: str
    approval: bool
    validator: object
    handler: object
    review: object = None
    output_policy: object = None


class Gateway:
    """Single-process policy enforcement point. All state is volatile.

    Deploy only behind a separate trusted execution boundary: code running in the
    same interpreter can bypass this object. Handlers must be bounded and trusted.
    """
    def __init__(self, *, clock=time.monotonic, limit=10, window=60, failure_limit=3, strict_output=False):
        require(type(limit) is int and 0 < limit <= 10000 and window > 0, "Invalid rate limit")
        require(type(failure_limit) is int and failure_limit > 0, "Invalid breaker")
        require(type(strict_output) is bool, "Invalid output policy mode")
        self.strict_output = strict_output
        self.clock = clock
        self.limit = limit
        self.window = window
        self.failure_limit = failure_limit
        self._lock = threading.RLock()
        self._principals = {}
        self._tools = {}
        self._requests = {}
        self._rate = {}
        self._failures = {}
        self._audit = deque(maxlen=10000)
        self._suppressed = {}
        self._stopped = False
        self._sealed = False

    def add_principal(self, name, tenant, token, role, scopes=(), ttl=3600):
        with self._lock:
            require(not self._sealed, "Gateway configuration sealed")
            identifier(name)
            identifier(tenant)
            require(role in ("agent", "approver", "operator"), "Invalid role")
            require(isinstance(scopes, (list, tuple, set, frozenset)), "Invalid scopes")
            scopes = frozenset(identifier(s) for s in scopes)
            require(type(ttl) is int and 0 < ttl <= 86400, "Invalid credential TTL")
            digest = token_hash(token)
            require(digest not in self._principals and all(p[0] != name for p in self._principals.values()),
                    "Duplicate principal")
            self._principals[digest] = (name, tenant, role, scopes, self.clock() + ttl)

    def register_tool(self, tool):
        with self._lock:
            require(not self._sealed and isinstance(tool, Tool), "Invalid registration")
            identifier(tool.name)
            identifier(tool.scope)
            require(tool.name not in self._tools and type(tool.approval) is bool and
                    callable(tool.validator) and callable(tool.handler) and
                    (not tool.approval or callable(tool.review)) and
                    (tool.output_policy is None or callable(tool.output_policy)) and
                    (not self.strict_output or callable(tool.output_policy)), "Invalid tool")
            self._tools[tool.name] = tool

    def seal(self):
        with self._lock:
            require(bool(self._tools) and bool(self._principals), "Empty gateway")
            self._sealed = True

    def _auth(self, token, role):
        try:
            digest = token_hash(token)
        except GateError:
            return None
        for expected, principal in self._principals.items():
            if hmac.compare_digest(expected, digest):
                return principal if principal[2] == role and self.clock() < principal[4] else None
        return None

    def _event(self, outcome, reason, principal=None, tool=None):
        # Do not let unauthenticated or throttled traffic evict authenticated audit events.
        if principal is None or reason == "rate_limit":
            key = ("anonymous" if principal is None else principal[0], reason)
            self._suppressed[key] = min(self._suppressed.get(key, 0) + 1, 2**63-1)
            return {"status": outcome, "reason": reason}
        self._audit.append({"event": outcome, "reason": reason,
                            "principal": principal[0] if principal else None,
                            "tenant": principal[1] if principal else None,
                            "tool": tool.name if tool else None,
                            "monotonic_time": self.clock()})
        return {"status": outcome, "reason": reason}

    def _purge(self):
        now = self.clock()
        for key in list(self._requests):
            if self._requests[key]["expires"] <= now:
                del self._requests[key]

    def _budget(self, principal):
        key = principal[0]
        times = self._rate.setdefault(key, deque())
        now = self.clock()
        while times and times[0] <= now - self.window:
            times.popleft()
        if len(times) >= self.limit:
            return False
        times.append(now)
        return True

    def invoke(self, token, tool_name, args, approval_id=None):
        with self._lock:
            principal = self._auth(token, "agent")
            if not self._sealed or not principal or self._stopped:
                return self._event("DENY", "unavailable_or_unauthorized", principal)
            if not self._budget(principal):
                return self._event("DENY", "rate_limit", principal)
            tool = self._tools.get(tool_name) if isinstance(tool_name, str) else None
            if not tool or tool.scope not in principal[3]:
                return self._event("DENY", "tool_not_authorized", principal)
            breaker_key = (principal[1], tool.name)
            if self._failures.get(breaker_key, 0) >= self.failure_limit:
                return self._event("DENY", "circuit_open", principal, tool)
            try:
                raw = canonical(args)
                clean = json.loads(raw)
                # Validators receive an isolated copy, not the authorized handler arguments.
                validation_copy = json.loads(raw)
                if (tool.validator(validation_copy, principal[1]) is not True or
                        bounded_json(validation_copy) != raw):
                    return self._event("DENY", "argument_policy", principal, tool)
            except Exception:
                return self._event("DENY", "argument_policy", principal, tool)
            fingerprint = hashlib.sha256(raw).hexdigest()
            self._purge()
            if tool.approval:
                if approval_id is None:
                    if len(self._requests) >= 1000 or sum(v['agent'] == principal[0] for v in self._requests.values()) >= 10:
                        return self._event("DENY", "approval_queue_full", principal, tool)
                    try:
                        review_copy = json.loads(raw)
                        review = tool.review(review_copy, principal[1])
                        require(bounded_json(review_copy) == raw, "Approval arguments changed")
                        public_text(review)
                        require(isinstance(review, str) and 0 < len(review) <= 512 and
                                not any(ord(c) < 32 or ord(c) == 127 for c in review), "Invalid approval review")
                    except Exception:
                        return self._event("DENY", "approval_review_failed", principal, tool)
                    key = secrets.token_urlsafe(24)
                    self._requests[key] = {"agent": principal[0], "tenant": principal[1],
                                           "tool": tool.name, "fingerprint": fingerprint,
                                           "expires": self.clock() + 120, "approved": False, "review": review}
                    result = self._event("APPROVAL_REQUIRED", "high_impact_action", principal, tool)
                    result["approval_id"] = key
                    return result
                request = self._requests.get(approval_id) if isinstance(approval_id, str) else None
                if (not request or not request["approved"] or
                    (request["agent"], request["tenant"], request["tool"], request["fingerprint"]) !=
                        (principal[0], principal[1], tool.name, fingerprint)):
                    return self._event("DENY", "invalid_approval", principal, tool)
                del self._requests[approval_id]  # consume before side effect
            elif approval_id is not None:
                return self._event("DENY", "unexpected_approval", principal, tool)
            try:
                output = tool.handler(clean, principal[1])
                # Validate JSON serializability and bound response. Trusted handlers
                # must enforce their own resource ownership and output classification.
                encoded = output_guard(output)
                if tool.output_policy is not None and tool.output_policy(json.loads(encoded), principal[1]) is not True:
                    raise GateError("Tool response policy rejected")
            except Exception:
                self._failures[breaker_key] = self._failures.get(breaker_key, 0) + 1
                return self._event("ERROR", "tool_failure", principal, tool)
            self._failures[breaker_key] = 0
            result = self._event("ALLOW", "policy_satisfied", principal, tool)
            result["result"] = json.loads(encoded)
            return result

    def pending(self, token):
        """Approvers see a trusted, tenant-scoped action summary and exact request digest."""
        with self._lock:
            approver = self._auth(token, "approver")
            self._purge()
            if not approver or self._stopped:
                return []
            return [{"id": k, "agent": v["agent"], "tool": v["tool"], "fingerprint": v["fingerprint"], "review": v["review"]}
                    for k, v in self._requests.items() if v["tenant"] == approver[1] and not v["approved"]]

    def approve(self, token, approval_id, expected_fingerprint):
        with self._lock:
            approver = self._auth(token, "approver")
            self._purge()
            request = self._requests.get(approval_id) if isinstance(approval_id, str) else None
            if (not approver or self._stopped or not request or request["approved"]
                    or request["tenant"] != approver[1] or request["fingerprint"] != expected_fingerprint):
                return self._event("DENY", "approval_not_authorized", approver)
            request["approved"] = True
            return self._event("APPROVED", "separate_approver", approver, self._tools[request["tool"]])

    def stop(self, token):
        with self._lock:
            operator = self._auth(token, "operator")
            if not operator:
                return self._event("DENY", "operator_required")
            # Operator is an installation-wide administrator, not a tenant role.
            self._stopped = True
            self._requests.clear()
            return self._event("STOPPED", "operator_kill_switch", operator)

    def audit(self, token):
        with self._lock:
            operator = self._auth(token, "operator")
            if not operator:
                return None
            return [dict(event) for event in self._audit] + [
                {"event":"AGGREGATED_DENIAL", "principal":name, "reason":reason, "count":count}
                for (name, reason), count in sorted(self._suppressed.items())]
