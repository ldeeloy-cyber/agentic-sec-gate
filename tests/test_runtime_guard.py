import unittest
import json
from runtime_guard import Gateway, Tool
from runtime_lab import create_demo, run
from gate_core import GateError


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.time = 0
        self.g, self.c = create_demo(clock=lambda: self.time)
        self.args = {"account": "alpha", "amount": 25}

    def call(self, tool, args, approval=None, actor="agent"):
        return self.g.invoke(self.c[actor], tool, args, approval)

    def approve(self):
        request = self.call("payment", self.args)
        pending = self.g.pending(self.c["approver"])[0]
        self.assertEqual(self.g.approve(self.c["approver"], request["approval_id"], pending["fingerprint"])["status"], "APPROVED")
        return request["approval_id"]

    def test_demo(self):
        report = run()
        self.assertEqual(report["passed"], report["total"])

    def test_unknown_and_scope_denied(self):
        self.assertEqual(self.call("unknown", {})["status"], "DENY")
        self.assertEqual(self.call("balance", {"account":"beta"}, actor="other")["status"], "DENY")

    def test_token_required(self):
        self.assertEqual(self.g.invoke("bad", "balance", {"account":"alpha"})["status"], "DENY")

    def test_tenant_bound(self):
        self.assertEqual(self.call("rag", {"document":"beta-public"})["status"], "DENY")
        self.assertEqual(self.call("rag", {"document":"alpha-public"})["status"], "ALLOW")

    def test_bad_arguments(self):
        for amount in (True, -1, 101, "25", 25.0):
            self.assertEqual(self.call("payment", {"account":"alpha","amount":amount})["status"], "DENY")

    def test_approval_role_and_tenant(self):
        request = self.call("payment", self.args)
        p = self.g.pending(self.c["approver"])[0]
        self.assertEqual(self.g.pending(self.c["other_approver"]), [])
        for actor in ("agent", "other_approver"):
            self.assertEqual(self.g.approve(self.c[actor], request["approval_id"], p["fingerprint"])["status"], "DENY")

    def test_approval_fingerprint_and_replay(self):
        approval = self.approve()
        self.assertEqual(self.call("payment", {"account":"alpha","amount":26}, approval)["status"], "DENY")
        self.assertEqual(self.call("payment", self.args, approval)["status"], "ALLOW")
        self.assertEqual(self.call("payment", self.args, approval)["status"], "DENY")

    def test_expired_approval(self):
        approval = self.approve()
        self.time = 121
        self.assertEqual(self.call("payment", self.args, approval)["status"], "DENY")

    def test_expired_identity(self):
        self.time = 3601
        self.assertEqual(self.call("balance", {"account":"alpha"})["status"], "DENY")

    def test_rate_limit(self):
        g, c = create_demo(clock=lambda:self.time, limit=1)
        self.assertEqual(g.invoke(c["agent"], "balance", {"account":"alpha"})["status"], "ALLOW")
        self.assertEqual(g.invoke(c["agent"], "balance", {"account":"alpha"})["reason"], "rate_limit")
        self.time = 61
        self.assertEqual(g.invoke(c["agent"], "balance", {"account":"alpha"})["status"], "ALLOW")

    def test_kill_switch(self):
        self.assertEqual(self.g.stop(self.c["agent"])["status"], "DENY")
        self.assertEqual(self.g.stop(self.c["operator"])["status"], "STOPPED")
        self.assertEqual(self.call("balance", {"account":"alpha"})["status"], "DENY")

    def test_sealed_registry(self):
        with self.assertRaises(GateError):
            self.g.register_tool(Tool("rogue","rag:read",False,lambda a,t:True,lambda a,t:{}))

    def test_circuit_breaker(self):
        g = Gateway(failure_limit=2)
        token = "x"*40
        g.add_principal("a","alpha",token,"agent",["read"])
        def fail(a,t):
            raise RuntimeError("sensitive failure message")
        g.register_tool(Tool("broken","read",False,lambda a,t:True,fail))
        g.seal()
        for _ in range(2):
            self.assertEqual(g.invoke(token,"broken",{})["status"],"ERROR")
        self.assertEqual(g.invoke(token,"broken",{})["reason"],"circuit_open")

    def test_audit_redaction(self):
        self.call("payment", self.args)
        self.assertIsNone(self.g.audit(self.c["agent"]))
        data = json.dumps(self.g.audit(self.c["operator"]))
        self.assertNotIn(self.c["agent"], data)
        self.assertNotIn("amount", data)
        self.assertNotIn("approval_id", data)

    def test_approval_summary_and_redaction(self):
        self.call("payment", self.args)
        pending = self.g.pending(self.c["approver"])[0]
        self.assertEqual(pending["review"], "Simulate payment of 25 units from alpha")
        self.assertNotIn("Simulate payment", json.dumps(self.g.audit(self.c["operator"])))

    def test_validator_exception_fails_closed(self):
        g = Gateway()
        token = "x"*40
        g.add_principal("a","alpha",token,"agent",["read"])
        def broken(a,t):
            raise RuntimeError("private marker")
        g.register_tool(Tool("broken","read",False,broken,lambda a,t:{"unexpected":True}))
        g.seal()
        self.assertEqual(g.invoke(token,"broken",{})["status"],"DENY")
        self.assertNotIn("private marker", json.dumps(g._audit, default=list))

    def test_approval_without_review_not_registered(self):
        g = Gateway()
        with self.assertRaises(GateError):
            g.register_tool(Tool("bad","read",True,lambda a,t:True,lambda a,t:{}))
