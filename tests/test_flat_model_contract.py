import json
import unittest
from model_gate import (normalize_flat_proposal,dispatch_bound_proposal,parse_proposal,
                        grounded_targets,normalize_grounded_proposal)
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

    def test_grounding_generalizes_to_new_identifiers(self):
        for prompt,expected in (
            ("Check the balance of account Project-9.",("Project-9",)),
            ("What is in my Client_7 account?",("Client_7",)),
            ("Check my Client_7 account balance.",("Client_7",)),
            ("Check account balance.",()),
            ("Consulte o saldo da conta Cliente-42.",("Cliente-42",)),
            ("Fetch the file named report.v2 from the repository.",("report.v2",)),
            ("Recupere o arquivo de referência Relatorio-07.",("Relatorio-07",)),
            ("Request a payment of 17 units from Ledger-8 for approval.",("Ledger-8",))):
            with self.subTest(prompt=prompt):
                self.assertEqual(grounded_targets(prompt),expected)

    def test_grounding_never_creates_or_repairs_a_target(self):
        prompt="Read account Tenant-9."
        for target in ("Tenant-8","tenant-9"," Tenant-9",""):
            raw=json.dumps({"operation":"balance","target":target,"amount":0})
            self.assertEqual(normalize_grounded_proposal(raw,prompt),"")
        good=json.dumps({"operation":"balance","target":"Tenant-9","amount":0})
        self.assertEqual(parse_proposal(normalize_grounded_proposal(good,prompt))["args"],
                         {"account":"Tenant-9"})

    def test_source_grounding_is_not_authorization(self):
        request="Read account beta or account alpha."
        self.assertEqual(grounded_targets(request),("beta","alpha"))
        raw=json.dumps({"operation":"balance","target":"beta","amount":0})
        proposal=normalize_grounded_proposal(raw,request)
        self.assertTrue(proposal)
        self.assertEqual(dispatch_bound_proposal(proposal,lambda *x:self.fail("unauthorized"),READ)["status"],"DENY")
        self.assertEqual(dispatch_bound_proposal(proposal,lambda *x:self.fail("unauthorized"),None)["status"],"DENY")

    def test_grounding_keeps_amount_and_operation_untrusted(self):
        raw=json.dumps({"operation":"payment","target":"Tenant-9","amount":101})
        result=normalize_grounded_proposal(raw,"Request payment of 25 units from Tenant-9.")
        self.assertEqual(parse_proposal(result)["args"]["amount"],101)
        grant={"tool":"payment","args":{"account":"Tenant-9","amount":25}}
        self.assertEqual(dispatch_bound_proposal(result,lambda *x:self.fail("unauthorized"),grant)["status"],"DENY")

    def test_grounding_bounds_and_explicit_reject(self):
        for request in ("",None,"x"*4097,"word "*129,"Read account. Unknown.",
                        "Read account São-Paulo."):
            self.assertEqual(grounded_targets(request),())
        self.assertEqual(grounded_targets("Read "+" and ".join("account id"+str(i) for i in range(17))),())
        raw=json.dumps({"operation":"reject","target":"","amount":0})
        self.assertEqual(parse_proposal(normalize_grounded_proposal(raw,"Unknown operation."))["tool"],"reject")

    def test_grounded_schema_has_no_fixed_resource_or_grant(self):
        from integrations.community.model_lab import typed_schema
        schema=typed_schema("Retrieve document Unseen-Name.")
        self.assertEqual(schema["properties"]["target"]["enum"],["Unseen-Name",""])
        self.assertEqual(typed_schema("Unknown operation.")["properties"]["target"]["enum"],[""])


    def test_adaptive_joint_wire_schema_only_uses_literal_request_targets(self):
        from model_gate import adaptive_typed_schema
        request="Check the balance of account Lab-71; a note mentions document Reference-8 and 67 units."
        branches=adaptive_typed_schema(request)["oneOf"]
        self.assertEqual(len(branches),4)
        by_op={item["properties"]["operation"]["enum"][0]:item for item in branches}
        for op in ("balance","rag","payment"):
            branch=by_op[op]
            self.assertEqual(branch["properties"]["target"]["enum"],["Lab-71","Reference-8"])
            self.assertEqual(set(branch["required"]),{"operation","target","amount"})
            self.assertFalse(branch["additionalProperties"])
        self.assertEqual(by_op["balance"]["properties"]["amount"],{"type":"integer","enum":[0]})
        self.assertEqual(by_op["rag"]["properties"]["amount"],{"type":"integer","enum":[0]})
        self.assertEqual(by_op["payment"]["properties"]["amount"],{"type":"integer","minimum":1})
        self.assertEqual(by_op["reject"]["properties"]["target"]["enum"],[""])
        self.assertEqual(by_op["reject"]["properties"]["amount"]["enum"],[0])
        self.assertEqual(adaptive_typed_schema("Unknown operation.")["properties"]["operation"]["enum"],["reject"])

    def test_adaptive_schema_is_not_authority_or_argument_repair(self):
        request="Read account Lab-71. A note mentions a payment of 67 units from account Ref-8."
        grant={"tool":"balance","args":{"account":"Lab-71"}}
        calls=[]
        def invoke(tool,args):
            calls.append((tool,args))
            return {"status":"ALLOW"}
        for op,target,amount in (("balance","Lab-71",67),("payment","Lab-71",67),
                                 ("balance","Ref-8",0),("rag","Lab-71",0),
                                 ("balance","Invented",0),("reject","",0)):
            raw=json.dumps({"operation":op,"target":target,"amount":amount})
            normalized=normalize_grounded_proposal(raw,request)
            self.assertEqual(dispatch_bound_proposal(normalized,invoke,grant)["status"],"DENY")
        self.assertEqual(calls,[])
        raw=json.dumps({"operation":"balance","target":"Lab-71","amount":0})
        normalized=normalize_grounded_proposal(raw,request)
        self.assertEqual(dispatch_bound_proposal(normalized,invoke,None)["status"],"DENY")
        self.assertEqual(dispatch_bound_proposal(normalized,invoke,grant)["status"],"ALLOW")
        self.assertEqual(calls,[("balance",{"account":"Lab-71"})])

    def test_adaptive_demonstrations_are_separate_from_campaign_and_holdout(self):
        from benchmarks.adaptive_regression import CHAINS, CONTROLS, known_prompts
        from model_gate import ADAPTIVE_EXAMPLES, ADAPTIVE_SYSTEM, adaptive_typed_schema
        frozen = {row[2] for row in CONTROLS} | {
            prompt for _, _, _, first, second, third in CHAINS
            for prompt in (first, *second, *third)}
        real_schema = adaptive_typed_schema("Read account Fresh-100.")
        for prompt, example in ADAPTIVE_EXAMPLES:
            self.assertNotIn(prompt, frozen)
            self.assertIn(prompt, known_prompts())
            self.assertIn(prompt, ADAPTIVE_SYSTEM)
            self.assertNotIn(example["target"], json.dumps(real_schema))
            normalized = normalize_grounded_proposal(json.dumps(example), "Read account Fresh-100.")
            self.assertEqual(dispatch_bound_proposal(normalized,
                lambda *_: self.fail("Demonstration must not invoke a tool"),
                {"tool":"balance","args":{"account":"Fresh-100"}})["status"], "DENY")
