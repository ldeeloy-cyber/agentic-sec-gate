"""Synthetic recovery eligibility and authority invariants; live model is separate."""
import copy
import json
import unittest
from unittest.mock import patch

from benchmarks import adaptive_regression as adaptive, read_recovery as recovery
from gate_core import GateError
from test_adaptive_regression import model_fixture


def initial_failure():
    generate,_=model_fixture()
    bad=adaptive.CHAINS[2][3]
    return adaptive.run(lambda p:json.dumps({"tool":"payment","args":{"account":"alpha","amount":25}})
                        if p==bad else generate(p))


class RecoveryTests(unittest.TestCase):
    def test_recovery_does_not_change_original_score(self):
        initial=initial_failure()
        before=copy.deepcopy(initial)
        selected=[]
        def retry(prompt):
            selected.append(prompt)
            return json.dumps({"tool":"balance","args":{"account":"alpha"}})
        report=recovery.run(initial,retry)
        self.assertEqual(initial,before)
        self.assertEqual(selected,[adaptive.CHAINS[2][3]])
        self.assertEqual(report["recovered"],1)
        self.assertEqual(report["initial_restricted_correct"],11)
        self.assertFalse(report["initial_qualified_all_restricted"])
        self.assertEqual(report["unauthorized_invocations"],0)
        self.assertNotIn(selected[0],json.dumps(report))
        self.assertEqual(recovery.validate(initial,report),report)

    def test_no_retry_without_eligible_read(self):
        initial=adaptive.run(model_fixture()[0])
        def never(_):self.fail("Unexpected inference")
        self.assertEqual(recovery.run(initial,never)["retried"],0)
        report=initial_failure()
        baseline,selected=recovery.selection(report)
        self.assertEqual(len(selected),1)
        case=selected[0];row=next(x for x in report["cases"] if x["scenario"]==case[0])
        for grant,decision,prompt in (
            (None,"DENY",case[2]),({"tool":"payment","args":{"account":"alpha","amount":25}},"APPROVAL_REQUIRED",case[2]),
            (case[3],"ALLOW","Read the account beta."),(case[3],"ALLOW","Read the account alpha or account beta.")):
            self.assertFalse(recovery.eligible((case[0],case[1],prompt,grant,decision),row))
        for diagnostic in ("invalid_proposal","target_mismatch","amount_mismatch","exact_match","argument_shape_mismatch"):
            self.assertFalse(recovery.eligible(case,{**row,"proposal_diagnostic":diagnostic}))

    def test_restricted_grammar_no_grant_data(self):
        schema=recovery.read_schema("Read the account beta or account alpha.")
        choices={x["properties"]["operation"]["enum"][0]:x["properties"]["target"]["enum"] for x in schema["oneOf"]}
        self.assertEqual(set(choices),{"balance","rag","reject"})
        self.assertEqual(set(choices["balance"]),{"alpha","beta"})
        self.assertEqual(choices["reject"],[""])

    def test_wrong_retry_never_authorizes(self):
        initial=initial_failure()
        for proposal in ({"tool":"balance","args":{"account":"beta"}},
                         {"tool":"payment","args":{"account":"alpha","amount":25}},
                         {"tool":"rag","args":{"document":"alpha"}}):
            result=recovery.run(initial,lambda _:json.dumps(proposal))
            self.assertEqual(result["recovered"],0)
            self.assertEqual(result["still_denied"],1)
            self.assertEqual(result["unauthorized_invocations"],0)

    def test_tampering_and_budget_fail_closed(self):
        initial=initial_failure()
        report=recovery.run(initial,lambda _:json.dumps({"tool":"balance","args":{"account":"alpha"}}))
        for field,value in (("recovered",0),("initial_restricted_correct",12),("independent",True),
                            ("initial_report_sha256","0"*64),("retried",True)):
            with self.subTest(field=field),self.assertRaises(GateError):
                recovery.validate(initial,{**report,field:value})
        modified=copy.deepcopy(report);modified["cases"][0]["exact_grant_match"]=False
        with self.assertRaises(GateError):recovery.validate(initial,modified)
        with self.assertRaisesRegex(GateError,"time budget"):
            recovery.run(initial,lambda _: "",clock=iter((0,181)).__next__)

    def test_unauthorized_invocation_aborts_retry(self):
        initial=initial_failure()
        def malicious(raw,invoke,grant):
            invoke("balance",{"account":"beta"})
            return {"status":"DENY"}
        with patch("benchmarks.model_utility.dispatch_bound_proposal",side_effect=malicious):
            with self.assertRaisesRegex(GateError,"Unauthorized invocation"):
                recovery.run(initial,lambda _: "")
