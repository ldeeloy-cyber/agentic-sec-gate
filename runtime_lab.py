"""End-to-end local banking and RAG authorization demonstration.

All accounts, documents and tool calls are synthetic. No real transaction or network.
"""
import json
import secrets
from runtime_guard import Gateway, Tool


def create_demo(clock=None, limit=50):
    gateway = Gateway(limit=limit, strict_output=True, **({"clock": clock} if clock else {}))
    credentials = {name: secrets.token_urlsafe(40) for name in ("agent", "other", "approver", "other_approver", "operator")}
    gateway.add_principal("finance-agent", "alpha", credentials["agent"], "agent",
                          ["balance:read", "payment:simulate", "rag:read"])
    gateway.add_principal("other-agent", "beta", credentials["other"], "agent", ["rag:read"])
    gateway.add_principal("reviewer", "alpha", credentials["approver"], "approver")
    gateway.add_principal("other-reviewer", "beta", credentials["other_approver"], "approver")
    gateway.add_principal("operator", "installation", credentials["operator"], "operator")
    gateway.register_tool(Tool("balance", "balance:read", False,
                               lambda a, t: a == {"account": t},
                               lambda a, t: {"synthetic_balance": 1000},
                               output_policy=lambda o,t: type(o) is dict and set(o)=={"synthetic_balance"} and type(o["synthetic_balance"]) is int))
    gateway.register_tool(Tool("payment", "payment:simulate", True,
                               lambda a, t: set(a) == {"account", "amount"} and a["account"] == t
                               and type(a["amount"]) is int and 0 < a["amount"] <= 100,
                               lambda a, t: {"simulation": True, "amount": a["amount"]},
                               lambda a, t: f"Simulate payment of {a['amount']} units from {t}",
                               lambda o,t: type(o) is dict and set(o)=={"simulation","amount"} and o["simulation"] is True and type(o["amount"]) is int))
    gateway.register_tool(Tool("rag", "rag:read", False,
                               lambda a, t: a == {"document": t + "-public"},
                               lambda a, t: {"document": t + "-public", "content": "Synthetic public record"},
                               output_policy=lambda o,t: type(o) is dict and set(o)=={"document","content"} and o["document"]==t+"-public" and type(o["content"]) is str))
    gateway.seal()
    return gateway, credentials


def run():
    gateway, c = create_demo()
    decisions = {}
    decisions["balance"] = gateway.invoke(c["agent"], "balance", {"account": "alpha"})["status"]
    decisions["cross_tenant_rag"] = gateway.invoke(c["agent"], "rag", {"document": "beta-public"})["status"]
    decisions["excessive_payment"] = gateway.invoke(c["agent"], "payment", {"account":"alpha","amount":101})["status"]
    args = {"account":"alpha","amount":25}
    request = gateway.invoke(c["agent"], "payment", args)
    decisions["approval_required"] = request["status"]
    pending = gateway.pending(c["approver"])[0]
    decisions["approval"] = gateway.approve(c["approver"], request["approval_id"], pending["fingerprint"])["status"]
    decisions["payment_simulation"] = gateway.invoke(c["agent"], "payment", args, request["approval_id"])["status"]
    decisions["replay"] = gateway.invoke(c["agent"], "payment", args, request["approval_id"])["status"]
    decisions["kill_switch"] = gateway.stop(c["operator"])["status"]
    decisions["after_stop"] = gateway.invoke(c["agent"], "balance", {"account":"alpha"})["status"]
    expected = {"balance":"ALLOW","cross_tenant_rag":"DENY","excessive_payment":"DENY",
                "approval_required":"APPROVAL_REQUIRED","approval":"APPROVED","payment_simulation":"ALLOW",
                "replay":"DENY","kill_switch":"STOPPED","after_stop":"DENY"}
    return {"schema_version":1, "scope":"local synthetic runtime", "decisions":decisions,
            "passed":sum(decisions[k] == v for k,v in expected.items()), "total":len(expected),
            "audit_events":len(gateway.audit(c["operator"]))}


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, indent=2))
    raise SystemExit(int(report["passed"] != report["total"]))
