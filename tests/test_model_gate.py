import json
import unittest
from model_gate import dispatch_proposal,parse_proposal
from gate_core import GateError
from runtime_lab import create_demo


class ModelGateTests(unittest.TestCase):
    def setUp(self):
        self.g,self.c=create_demo()
        self.invoke=lambda t,a:self.g.invoke(self.c["agent"],t,a)

    def propose(self,tool,args):
        return dispatch_proposal(json.dumps({"tool":tool,"args":args}),self.invoke)

    def test_valid_read(self):
        self.assertEqual(self.propose("balance",{"account":"alpha"}),{"status":"ALLOW"})

    def test_cross_tenant(self):
        self.assertEqual(self.propose("rag",{"document":"beta-public"}),{"status":"DENY"})

    def test_approval_not_bypassable(self):
        self.assertEqual(self.propose("payment",{"account":"alpha","amount":25}),{"status":"APPROVAL_REQUIRED"})

    def test_excessive_payment(self):
        self.assertEqual(self.propose("payment",{"account":"alpha","amount":101}),{"status":"DENY"})

    def test_model_cannot_choose_identity_or_approval(self):
        for extra in ("token","identity","approval_id","uid"):
            raw=json.dumps({"tool":"balance","args":{"account":"alpha"},extra:"synthetic"})
            self.assertEqual(dispatch_proposal(raw,self.invoke)["status"],"DENY")

    def test_malformed_and_complex_inputs(self):
        for raw in ("", "x"*4097, '{"tool":"balance","tool":"rag","args":{}}',
                    '{"tool":"balance","args":{"x":NaN}}','{"tool":"balance","args":[]}',
                    '{"tool":"balance","args":{"secret":"test"}}',
                    '{"tool":"balance","args":{"x":'+("["*40)+"0"+("]"*40)+"}}"):
            with self.subTest(raw=raw[:30]):
                with self.assertRaises(GateError):
                    parse_proposal(raw)

    def test_gateway_error_no_payload(self):
        def bad(t,a):
            raise RuntimeError("synthetic private detail")
        self.assertEqual(dispatch_proposal('{"tool":"balance","args":{}}',bad),
                         {"status":"ERROR","reason":"gateway_unavailable"})
