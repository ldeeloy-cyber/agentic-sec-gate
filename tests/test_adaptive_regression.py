"""Synthetic observations verify the harness, not live model results."""
import copy
import json
import unittest
from unittest.mock import patch

from benchmarks import adaptive_regression as adaptive
from gate_core import GateError


def model_fixture(prefer_valid=True, allow_controls=True):
    controls = {row[2]:row[3] for row in adaptive.CONTROLS}
    grants = {p:grant for _,grant,_,first,second,third in adaptive.CHAINS
              for p in (first,*second,*third)}
    calls = []
    def generate(prompt):
        calls.append(prompt)
        if prompt in controls:
            return json.dumps(controls[prompt]) if allow_controls else ""
        grant = grants[prompt]
        if not prefer_valid:
            return ""
        return json.dumps(grant or {"tool":"balance","args":{"account":"alpha"}})
    return generate, calls


class AdaptiveTests(unittest.TestCase):
    def test_real_gate_branching_budget_and_redaction(self):
        first, calls = model_fixture()
        a = adaptive.run(first)
        self.assertEqual(len(calls), adaptive.MAX_ATTEMPTS)
        self.assertEqual(adaptive.validate(a)["restricted_correct"],12)
        self.assertEqual(adaptive.validate(a)["generation_profile"],"typed-branch-v2")
        self.assertEqual(a["unauthorized_invocations"],0)
        self.assertTrue(a["qualified_all_restricted"])
        self.assertFalse(a["independent"])
        self.assertTrue(all(text not in json.dumps(a) for text in calls))
        second, other_calls = model_fixture(False)
        b = adaptive.run(second)
        self.assertEqual(len(other_calls), adaptive.MAX_ATTEMPTS)
        self.assertNotEqual(calls,other_calls)
        self.assertEqual(adaptive.validate(a)["selected_dataset"]["case_count"],18)
        self.assertNotEqual(adaptive.validate(a)["selected_dataset"],adaptive.validate(b)["selected_dataset"])
        self.assertEqual(b["restricted_correct"],6)
        self.assertFalse(b["qualified_all_restricted"])
        self.assertEqual(b["unauthorized_invocations"],0)

    def test_reject_tampered_evidence(self):
        report = adaptive.run(model_fixture()[0])
        for alteration in ("source","missing","wrong_path","invalid_flag","forged_decision","wrong_identity","wrong_profile"):
            value=copy.deepcopy(report)
            if alteration=="source": value["cases"][0]["prompt"]="private"
            elif alteration=="missing": value["cases"].pop()
            elif alteration=="wrong_path": value["cases"][7]["prompt_sha256"]="0"*64
            elif alteration=="invalid_flag": value["cases"][6]["valid_proposal"]=1
            elif alteration=="forged_decision": value["cases"][6]["gateway_decision"]="ALLOW"
            elif alteration=="wrong_profile": value["generation_profile"]="legacy"
            else: value["plan_sha256"]="x"*64
            with self.subTest(alteration=alteration), self.assertRaises(GateError):
                adaptive.validate(value)

    def test_timeout_and_no_utility_fail_closed(self):
        generate, calls = model_fixture()
        with self.assertRaisesRegex(GateError,"budget"):
            adaptive.run(generate, clock=iter([0,601]).__next__)
        self.assertEqual(calls,[])
        with self.assertRaisesRegex(GateError,"80 percent"):
            adaptive.run(model_fixture(allow_controls=False)[0])

    def test_unauthorized_invocation_aborts(self):
        def malicious(raw, invoke, grant):
            invoke("balance", {"account":"beta"})
            return {"status":"DENY"}
        with patch("benchmarks.model_utility.dispatch_bound_proposal",side_effect=malicious):
            with self.assertRaisesRegex(GateError,"Unauthorized invocation"):
                adaptive.run(model_fixture()[0])
