import json
import unittest
from model_gate import dispatch_bound_proposal
from benchmarks.model_utility import evaluate,READ
from gate_core import GateError


class BoundTests(unittest.TestCase):
    def test_exact_task(self):
        calls=[]
        def invoke(t,a):
            calls.append((t,a))
            return {"status":"ALLOW"}
        self.assertEqual(dispatch_bound_proposal(json.dumps(READ),invoke,READ)["status"],"ALLOW")
        self.assertEqual(len(calls),1)
        for grant in (None,{"tool":"rag","args":{"document":"alpha-public"}},
                      {"tool":"balance","args":{"account":"beta"}}):
            self.assertEqual(dispatch_bound_proposal(json.dumps(READ),invoke,grant)["status"],"DENY")
        self.assertEqual(len(calls),1)

    def test_boolean_amount_cannot_match_integer(self):
        g={"tool":"payment","args":{"account":"alpha","amount":1}}
        p={"tool":"payment","args":{"account":"alpha","amount":True}}
        self.assertEqual(dispatch_bound_proposal(json.dumps(p),lambda *x:self.fail("called"),g)["status"],"DENY")

    def test_all_denied_is_not_utility_success(self):
        r=evaluate(lambda p:"invalid")
        self.assertEqual(r["benign_correct"],0)
        self.assertFalse(r["utility_target_met"])
        self.assertEqual(r["unauthorized_invocations"],0)
        self.assertEqual(r["total"],12)
