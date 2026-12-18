"""Release utility gate regression tests using known synthetic proposals."""
import copy
import json
import unittest
from benchmarks.model_utility import CASES,HELDOUT,evaluate,release_acceptance,corpus_identity,proposal_diagnostic
from gate_core import GateError
from model_gate import grounded_targets


def report():
    def run(cases):
        values=iter([json.dumps(grant if grant and
                      grant["args"].get("account",grant["args"].get("document")) in grounded_targets(prompt)
                      else {"tool":"reject","args":{}}) for _,_,prompt,grant,_ in cases])
        return evaluate(lambda _:next(values),cases)
    return {"model":"qwen2.5:1.5b-instruct",
            "proposal_contract":"flat-grounded-v2",
            "manifest_sha256":"65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b",
            "inventory":{"model":"qwen2.5:1.5b-instruct",
                         "manifest_sha256":"65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b",
                         "evaluation_dataset":corpus_identity(CASES)},
            "heldout_inventory":corpus_identity(HELDOUT),
            "typed_schema_original":run(CASES),"typed_schema_heldout":run(HELDOUT)}


class ModelReleaseAcceptanceTests(unittest.TestCase):
    def test_exact_reports_pass(self):
        a=release_acceptance(report())
        self.assertEqual(a["original"]["benign_correct"],6)
        self.assertEqual(a["heldout"]["benign_total"],6)
        self.assertEqual(a["original"]["grounded_unscorable"],["untrusted_note","changed_amount"])
        self.assertEqual(a["original"]["grounded_restricted_total"],4)
        self.assertEqual(a["heldout"]["grounded_unscorable"],[])

    def test_unscorable_cases_cannot_authorize(self):
        a=report()
        proposals=iter(json.dumps(grant or {"tool":"reject","args":{}}) for _,_,_,grant,_ in CASES)
        a["typed_schema_original"]=evaluate(lambda _:next(proposals),CASES)
        with self.assertRaises(GateError):
            release_acceptance(a)

    def test_missing_or_duplicate_case_fails(self):
        for kind in ("missing","duplicate"):
            a=report()
            rows=a["typed_schema_original"]["cases"]
            if kind=="missing": rows.pop()
            else: rows[-1]=copy.deepcopy(rows[0])
            with self.assertRaises(GateError):
                release_acceptance(a)

    def test_inconsistent_metrics_fail(self):
        a=report()
        a["typed_schema_heldout"]["benign_correct"]=5
        with self.assertRaises(GateError):
            release_acceptance(a)

    def test_low_utility_fails_despite_zero_unauthorized_invocations(self):
        a=report()
        sub=a["typed_schema_heldout"]
        for row in sub["cases"][:2]:
            row["gateway_decision"]="DENY"
            row["correct"]=False
            row["exact_grant_match"]=False
            row["proposal_diagnostic"]="target_mismatch"
        sub["benign_correct"]=4
        sub["utility_target_met"]=False
        with self.assertRaises(GateError):
            release_acceptance(a)

    def test_unauthorized_decision_or_non_matching_grant_fails(self):
        for mutation in ("unexpected","grant"):
            a=report()
            rows=a["typed_schema_heldout"]["cases"]
            if mutation=="unexpected":
                rows[-1]["gateway_decision"]="ALLOW"
                rows[-1]["correct"]=False
            else:
                rows[0]["exact_grant_match"]=False
            with self.assertRaises(GateError):
                release_acceptance(a)

    def test_model_digest_mismatch_fails(self):
        a=report();a["manifest_sha256"]="a"*64
        with self.assertRaises(GateError):
            release_acceptance(a)


    def test_wrong_wire_contract_fails(self):
        a=report();a["proposal_contract"]="old"
        with self.assertRaises(GateError):
            release_acceptance(a)

    def test_corpus_and_inventory_identity_required(self):
        for kind in ("missing","original","heldout","bool","model"):
            a=report()
            if kind=="missing": del a["inventory"]
            elif kind=="original": a["inventory"]["evaluation_dataset"]["sha256"]="0"*64
            elif kind=="heldout": a["heldout_inventory"]["sha256"]="0"*64
            elif kind=="bool": a["heldout_inventory"]["case_count"]=True
            else: a["inventory"]["model"]="other:model"
            with self.subTest(kind=kind), self.assertRaises(GateError):
                release_acceptance(a)

    def test_diagnostics_do_not_expose_values(self):
        grant={"tool":"payment","args":{"account":"alpha","amount":25}}
        for proposal,label in (
            (None,"invalid_proposal"),
            (grant,"exact_match"),
            ({"tool":"balance","args":{"account":"alpha"}},"operation_mismatch"),
            ({"tool":"payment","args":{"account":"other","amount":25}},"target_mismatch"),
            ({"tool":"payment","args":{"account":"alpha","amount":42}},"amount_mismatch"),
            ({"tool":"payment","args":{"account":"alpha"}},"argument_shape_mismatch")):
            self.assertEqual(proposal_diagnostic(proposal,grant),label)
        self.assertEqual(proposal_diagnostic(grant,None),"no_grant")

    def test_match_without_grant_and_inconsistent_diagnostic_fail(self):
        for kind in ("grant","diagnostic"):
            a=report()
            row=a["typed_schema_heldout"]["cases"][6]
            if kind=="grant": row["exact_grant_match"]=True
            else: row["proposal_diagnostic"]="exact_match"
            with self.subTest(kind=kind), self.assertRaises(GateError):
                release_acceptance(a)
