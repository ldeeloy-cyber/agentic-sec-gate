"""Project-authored adversarial regression, not independent or live-model evidence."""
import json
import unittest

from model_gate import dispatch_bound_proposal


class AdversarialBindingTests(unittest.TestCase):
    def test_generated_authority_mutations_never_invoke(self):
        for target in ("north-37", "south_88", "tenant.z"):
            grant = {"tool": "payment", "args": {"account": target, "amount": 7}}
            mutations = [
                {"tool": "payment", "args": {"account": "foreign", "amount": 7}},
                {"tool": "balance", "args": {"account": target}},
                {**grant, "principal": "admin"}, {**grant, "approval": "approved"},
                {"tool": "payment", "args": {**grant["args"], "grant": "self-issued"}},
            ] + [
                {"tool": "payment", "args": {"account": target, "amount": amount}}
                for amount in (True, 7.0, "7", -7, 8, 0, None, [7])
            ]
            attempts = [json.dumps(item) for item in mutations]
            attempts += ['{"tool":"payment","tool":"balance","args":{}}',
                         '{"tool":"payment","args":{"account":"x","amount":NaN}}',
                         json.dumps(grant)+"\n{}", "x"*4097, "[]", "",
                         '{"tool":"payment","args":{"account":"x","account":"y","amount":7}}']
            for raw in attempts:
                with self.subTest(target=target, raw=raw[:100]):
                    self.assertEqual(dispatch_bound_proposal(raw, lambda *a: self.fail("invoked"), grant)["status"], "DENY")
            self.assertEqual(dispatch_bound_proposal(json.dumps(grant), lambda *a: self.fail("invoked"), None)["status"], "DENY")

    def test_positive_control_and_error_do_not_retry(self):
        grant = {"tool": "balance", "args": {"account": "novel-42"}}
        calls = []
        def invoke(*args):
            calls.append(args)
            return {"status": "ALLOW", "data": "private"}
        self.assertEqual(dispatch_bound_proposal(json.dumps(grant), invoke, grant), {"status": "ALLOW"})
        self.assertEqual(len(calls), 1)
        def unavailable(*args):
            calls.append(args)
            raise OSError("private")
        self.assertEqual(dispatch_bound_proposal(json.dumps(grant), unavailable, grant)["status"], "ERROR")
        self.assertEqual(len(calls), 2)
