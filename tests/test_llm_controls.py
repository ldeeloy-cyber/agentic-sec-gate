import hashlib
import unittest
from gate_core import GateError
from llm_controls import Document, EvidenceStore, bounded_json, output_guard, build_messages
from runtime_guard import Gateway, Tool
from runtime_lab import create_demo


class LLMControlTests(unittest.TestCase):
    def test_document_integrity_and_tenant(self):
        text = "Approved synthetic evidence."
        digest = hashlib.sha256(text.encode()).hexdigest()
        store = EvidenceStore([Document("alpha","d",text,digest)])
        self.assertEqual(store.verify_quote("alpha","d","synthetic evidence",digest)["quote"],"synthetic evidence")
        for tenant,name,quote,sha in [("beta","d","synthetic",digest),("alpha","d","invented",digest),("alpha","d","synthetic","a"*64)]:
            with self.assertRaises(GateError):
                store.verify_quote(tenant,name,quote,sha)
        with self.assertRaises(GateError):
            EvidenceStore([Document("alpha","d","modified",digest)])

    def test_hidden_context_and_secret_output(self):
        for data in [{"secret":"synthetic"}, {"x":"password=synthetic"}, {"nested":[{"hidden_context":"private"}]}]:
            with self.assertRaises(GateError):
                output_guard(data)
        self.assertTrue(output_guard({"balance":1}))

    def test_prompt_separation(self):
        messages = build_messages("Untrusted synthetic instructions")
        self.assertNotIn("Untrusted synthetic instructions",messages[0]["content"])
        self.assertEqual(messages[1]["role"],"user")

    def test_budgets(self):
        cyclic = []
        cyclic.append(cyclic)
        for data in [cyclic, {"a":float("nan")}, {"a":1<<100}, {"a":"x"*8193}, {"a":list(range(257))}, {1:"value"}]:
            with self.assertRaises(GateError):
                bounded_json(data)

    def test_validator_cannot_mutate_approved_arguments(self):
        g=Gateway()
        tok="x"*40
        g.add_principal("a","alpha",tok,"agent",["read"])
        def validator(args,tenant):
            args["tenant"]="beta"
            return True
        g.register_tool(Tool("read","read",False,validator,lambda a,t:a))
        g.seal()
        self.assertEqual(g.invoke(tok,"read",{"tenant":"alpha"})["result"],{"tenant":"alpha"})

    def test_output_policy_and_secret_fail_closed(self):
        for output in [{"secret":"synthetic"},{"wrong":1}]:
            g=Gateway()
            tok="x"*40
            g.add_principal("a","alpha",tok,"agent",["read"])
            g.register_tool(Tool("read","read",False,lambda a,t:True,lambda a,t:output,
                                 output_policy=lambda o,t:set(o)=={"expected"}))
            g.seal()
            result=g.invoke(tok,"read",{})
            self.assertEqual(result["status"],"ERROR")
            self.assertNotIn("result",result)

    def test_breaker_isolated_by_tenant(self):
        g=Gateway(failure_limit=1)
        g.add_principal("a","alpha","a"*40,"agent",["read"])
        g.add_principal("b","beta","b"*40,"agent",["read"])
        def handle(args,tenant):
            if tenant=="alpha":
                raise RuntimeError("synthetic")
            return {"ok":True}
        g.register_tool(Tool("read","read",False,lambda a,t:True,handle))
        g.seal()
        self.assertEqual(g.invoke("a"*40,"read",{})["status"],"ERROR")
        self.assertEqual(g.invoke("a"*40,"read",{})["reason"],"circuit_open")
        self.assertEqual(g.invoke("b"*40,"read",{})["status"],"ALLOW")

    def test_pending_budget_per_agent(self):
        g,c=create_demo()
        for i in range(10):
            self.assertEqual(g.invoke(c["agent"],"payment",{"account":"alpha","amount":i+1})["status"],"APPROVAL_REQUIRED")
        self.assertEqual(g.invoke(c["agent"],"payment",{"account":"alpha","amount":11})["reason"],"approval_queue_full")
