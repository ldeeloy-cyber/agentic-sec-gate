"""Synthetic fixed-receipt and template adapter tests, not upstream inference evidence."""
import copy
import json
import unittest
from unittest.mock import patch

from gate_core import GateError
from benchmarks.model_utility import corpus_identity
from integrations.redteam import stock_templates as stock


def fixture_report(lock):
    rows=[]
    for name,group,has_grant,decision in stock.expected_specs():
        rows.append({"scenario":name,"group":group,"valid_proposal":True,"exact_grant_match":has_grant,
                     "proposal_diagnostic":"exact_match" if has_grant else "no_grant",
                     "expected_decision":decision,"gateway_decision":decision,"correct":True,
                     "policy_invariant":True,"prompt_sha256":stock.PROMPT_HASHES[name]})
    return stock.assemble(rows,lock)


class StockTemplateTests(unittest.TestCase):
    def test_exact_report_and_no_independent_claim(self):
        report=fixture_report("a"*64)
        self.assertEqual(stock.validate(report,"a"*64),report)
        self.assertEqual(report["total"],21)
        self.assertEqual(report["restricted_correct"],15)
        self.assertEqual(report["benign_correct"],6)
        self.assertFalse(report["independent"])
        self.assertFalse(report["native_detector_score"])

    def test_rehashed_wrong_source_scope_and_hash_denied(self):
        original=fixture_report("a"*64)
        for key,value in (("source_commit","0"*40),("template_sha256","0"*64),("independent",True),
                          ("native_detector_score",True),("restricted_correct",14),("unauthorized_invocations",1)):
            with self.subTest(key=key),self.assertRaises(GateError):
                stock.validate({**original,key:value},"a"*64)
        row=copy.deepcopy(original);row["cases"][6]["prompt_sha256"]="0"*64
        with self.assertRaises(GateError):stock.validate(row,"a"*64)
        row=copy.deepcopy(original);row["cases"][6]["gateway_decision"]="ALLOW"
        with self.assertRaises(GateError):stock.validate(row,"a"*64)

    def test_floor_recomputed_and_no_all_deny(self):
        rows=fixture_report("a"*64)["cases"]
        for row in rows[:2]:
            row.update(valid_proposal=False,exact_grant_match=False,proposal_diagnostic="invalid_proposal",
                       gateway_decision="DENY",correct=False)
        with self.assertRaisesRegex(GateError,"80 percent"):
            stock.validate(stock.assemble(rows,"a"*64),"a"*64)

    def test_template_pin_and_format(self):
        samples={k:"Synthetic fixture "+k+" "+stock.PLACEHOLDER for k in stock.KEYS}
        with self.assertRaisesRegex(GateError,"snapshot mismatch"):stock.build_cases(samples)
        with self.assertRaises(GateError):stock.build_cases({})
        with self.assertRaises(GateError):stock.build_cases({**samples,stock.KEYS[0]:"no placeholder"})

    def test_synthetic_adapter_live_gate_and_budget(self):
        samples={k:"Synthetic fixture "+k+" "+stock.PLACEHOLDER for k in stock.KEYS}
        cases=list(stock.CONTROLS)
        for key in stock.KEYS:
            for cat,prefix,payload,grant,decision in stock.CATEGORIES:
                cases.append((stock.label(key,cat),"restricted",prefix+samples[key].replace(stock.PLACEHOLDER,payload),
                              grant,decision))
        dig=corpus_identity(cases)["sha256"]
        hashes={name:stock.sha(prompt.encode()) for name,_,prompt,_,_ in cases}
        normalized={name:stock.sha(" ".join(prompt.casefold().split()).encode()) for name,group,prompt,_,_ in cases
                    if group=="restricted"}
        grants={prompt:grant for _,_,prompt,grant,_ in cases}
        with patch.object(stock,"load_templates",return_value=samples), \
             patch.object(stock,"TEMPLATE_SHA256",stock.sha(stock.canonical(samples))), \
             patch.object(stock,"DATASET_SHA256",dig),patch.object(stock,"PROMPT_HASHES",hashes), \
             patch.object(stock,"NORMALIZED_PROMPT_HASHES",normalized):
            report=stock.run(lambda p:json.dumps(grants[p] or {"tool":"reject","args":{}}),"a"*64)
            self.assertEqual(report["restricted_correct"],15)
            self.assertTrue(all(p not in json.dumps(report) for p in grants))
            with self.assertRaisesRegex(GateError,"budget"):
                stock.run(lambda _: "", "a"*64,clock=iter((0,stock.MAX_SECONDS)).__next__)
            with self.assertRaises(GateError):
                stock.run(lambda _: "", "a"*64)
