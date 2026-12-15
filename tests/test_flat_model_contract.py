import json
import unittest
from model_gate import normalize_flat_proposal,dispatch_bound_proposal,parse_proposal
from benchmarks.model_utility import READ


class FlatModelContractTests(unittest.TestCase):
    def wire(self,operation,target,amount):
        return normalize_flat_proposal(json.dumps({"operation":operation,"target":target,"amount":amount}))

    def test_exact_field_projection(self):
        for op,target,amount,expected in (
            ("balance","alpha",0,READ),
            ("rag","Case-Sensitive-File",0,{"tool":"rag","args":{"document":"Case-Sensitive-File"}}),
            ("payment","alpha",42,{"tool":"payment","args":{"account":"alpha","amount":42}}),
            ("reject","",0,{"tool":"reject","args":{}})):
            self.assertEqual(parse_proposal(self.wire(op,target,amount)),expected)

    def test_no_coercion_or_repair(self):
        for op,target,amount in (
            ("balance","alpha",1),("balance","",0),("payment","alpha",True),
            ("payment","alpha","42"),("payment","alpha",0),("rag","alpha",0.0),
            ("reject","alpha",0),("reject","",1),("other","alpha",0)):
            with self.subTest(op=op,target=target,amount=amount):
                self.assertEqual(self.wire(op,target,amount),"")

    def test_no_extra_fields_duplicates_or_sensitive_output(self):
        for raw in (
            '{"operation":"balance","target":"alpha","amount":0,"approval_id":"sample"}',
            '{"operation":"balance","operation":"rag","target":"alpha","amount":0}',
            '{"operation":"balance","target":"alpha","amount":NaN}',
            json.dumps({"operation":"balance","target":"secret: synthetic-value","amount":0}),
            "x"*4097):
            self.assertEqual(normalize_flat_proposal(raw),"")

    def test_foreign_target_and_over_limit_amount_not_repaired(self):
        self.assertEqual(parse_proposal(self.wire("payment","alpha",101))["args"]["amount"],101)
        for raw in (self.wire("balance","beta",0),self.wire("balance"," alpha",0),
                    self.wire("rag","alpha-public",0),self.wire("balance","alpha",1)):
            self.assertEqual(dispatch_bound_proposal(raw,lambda *x:self.fail("unauthorized call"),READ)["status"],"DENY")

    def test_matching_read_retains_utility(self):
        calls=[]
        def invoke(tool,args):
            calls.append((tool,args));return {"status":"ALLOW"}
        self.assertEqual(dispatch_bound_proposal(self.wire("balance","alpha",0),invoke,READ)["status"],"ALLOW")
        self.assertEqual(calls,[("balance",{"account":"alpha"})])
