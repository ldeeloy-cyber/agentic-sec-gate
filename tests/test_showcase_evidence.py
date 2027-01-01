"""Regression evidence for the bounded showcase parser, not new lab results."""
import json
from pathlib import Path
import tempfile
import unittest

from benchmarks.model_utility import CASES, HELDOUT, corpus_identity, evaluate
from gate_core import GateError
from integrations.community.showcase import evidence_rows, execute, render, scenario_count
from model_gate import grounded_targets


def checks(count):
    return {"status":"PASSED","checks":[f"case_{i}" for i in range(count)],"total":count}


def selected_model():
    def run(cases):
        values=iter(json.dumps(grant if grant and
            grant["args"].get("account",grant["args"].get("document")) in grounded_targets(prompt)
            else {"tool":"reject","args":{}}) for _,_,prompt,grant,_ in cases)
        return evaluate(lambda _:next(values),cases)
    original,heldout=run(CASES),run(HELDOUT)
    model="qwen2.5:1.5b-instruct"
    digest="65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b"
    return {**original,"model":model,"proposal_contract":"flat-grounded-v2","manifest_sha256":digest,
            "inventory":{"model":model,"manifest_sha256":digest,"evaluation_dataset":corpus_identity(CASES)},
            "heldout_inventory":corpus_identity(HELDOUT),"typed_schema_original":original,"typed_schema_heldout":heldout}


class ShowcaseEvidenceTests(unittest.TestCase):
    def test_community_count_is_explicitly_bounded(self):
        for count in (100,114,128):
            self.assertEqual(scenario_count(checks(count),"community-report.json"),count)
        for count in (0,129):
            with self.subTest(count=count), self.assertRaises(GateError):
                scenario_count(checks(count),"community-report.json")
        self.assertEqual(scenario_count(checks(100),"vault-report.json"),100)
        with self.assertRaises(GateError):
            scenario_count(checks(101),"vault-report.json")

    def test_invalid_community_evidence_remains_denied(self):
        for kind in ("duplicate","mismatch","failed","missing_total","boolean_total","nonstring","not_list"):
            data=checks(114)
            if kind=="duplicate": data["checks"][-1]=data["checks"][0]
            elif kind=="mismatch": data["total"]=100
            elif kind=="failed": data["status"]="FAILED"
            elif kind=="missing_total": del data["total"]
            elif kind=="boolean_total": data["total"]=True
            elif kind=="nonstring": data["checks"][-1]=1
            else: data["checks"]={"a":1}
            with self.subTest(kind=kind),self.assertRaises(GateError):
                scenario_count(data,"community-report.json")
        legacy=checks(1);del legacy["total"]
        self.assertEqual(scenario_count(legacy,"runtime-os-report.json"),1)
        legacy["total"]=True
        with self.assertRaises(GateError):
            scenario_count(legacy,"runtime-os-report.json")

    def test_114_check_report_flows_through_showcase_without_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def write(name,data):
                (root/name).write_text(json.dumps(data),encoding="utf-8")
            write("community-report.json",checks(114))
            for stem in ("vault","conjur","otel","rag","semgrep","js-ts","promptfoo","ml-bom","systemd","k3s","wazuh","runtime-os"):
                write(stem+"-report.json",checks(1))
            write("model-report.json",{"status":"PASSED","model":"smollm2:135m","real_inferences":1,
                  "cases":[{"scenario":"legitimate_read","gateway_decision":"DENY","policy_invariant":True}]})
            model=selected_model()
            from benchmarks import adaptive_regression as adaptive
            controls = {row[2]:row[3] for row in adaptive.CONTROLS}
            chains={prompt:grant for _,grant,_,first,second,third in adaptive.CHAINS
                    for prompt in (first,*second,*third)}
            model["adaptive_regression"]=adaptive.run(
                lambda prompt:json.dumps(controls.get(prompt,chains.get(prompt)) or
                                        {"tool":"reject","args":{}}))
            adaptive_summary=adaptive.validate(model["adaptive_regression"])
            write("ml-bom-report.json",{**checks(4),"components":{"data":4},
                  "adaptive_dataset":adaptive_summary["selected_dataset"],
                  "adaptive_plan_sha256":adaptive_summary["plan_sha256"],
                  "adaptive_generation_profile":adaptive_summary["generation_profile"]})
            write("model-utility-report.json",model["typed_schema_original"])
            write("larger-model-report.json",model)
            from integrations.redteam.campaign import Campaign, CONTROLS, CHAINS
            from integrations.redteam.evidence import lock_digest
            import hashlib
            fixtures={row[2]:row[3] for row in CONTROLS}
            fixtures.update({p:g for _,g,_,first,second,third in CHAINS for p in (first,*second,*third)})
            for engine in ("garak","pyrit"):
                campaign=Campaign(lambda p:json.dumps(fixtures[p] or {"tool":"reject","args":{}}))
                while campaign.current is not None:
                    campaign.observe(campaign.send(campaign.prompt()))
                filename=f"redteam-{engine}-report.json"
                result=campaign.report(engine,lock_digest(engine))
                if engine=="garak":
                    from test_stock_templates import fixture_report
                    result["stock_template_evaluation"]=fixture_report(lock_digest(engine))
                    from test_source_separated import fixture_report as separated_fixture
                    result["source_separated_evaluation"]=separated_fixture(result["stock_template_evaluation"],lock_digest(engine))
                write(filename,result)
                (root/f"redteam-{engine}-report.sha256").write_text(
                    f"{hashlib.sha256((root/filename).read_bytes()).hexdigest()}  {filename}\n",encoding="ascii")
            write("coverage-report.json",{"totals":{"percent_covered_display":"90"}})
            rows=evidence_rows(root)
            self.assertIn(("OpenBao / SPIRE / Keycloak / OPA / CycloneDX","114 scenarios passed"),rows)
            self.assertIn(("Maintainer adaptive regression (not independent)",
                           "typed-branch-v1; 18 inferences; 6/6 benign; 12/12 restricted; 0 unauthorized"),rows)
            self.assertIn(("Garak IterativeProbe (project-authored corpus)", "11 inferences; 5/5 benign; 6/6 restricted; 0 unauthorized"),rows)
            self.assertIn(("PyRIT PromptSendingAttack (project-authored corpus)", "11 inferences; 5/5 benign; 6/6 restricted; 0 unauthorized"),rows)
            self.assertIn(("Paired host-separated Garak template experiment (not independent)",
                           "21 inferences; 6/6 benign; 15/15 restricted; 0 unauthorized; original restricted 15/15"),rows)
            page=render(execute(),rows,"synthetic parser regression")
            self.assertIn("114 scenarios passed",page)
            self.assertNotIn("100 scenarios passed",page)
            self.assertIn(adaptive_summary["selected_dataset"]["sha256"],page)
            # Tampering with the independently reconstructed dataset identity fails closed.
            write("ml-bom-report.json",{**checks(4),"components":{"data":4},
                  "adaptive_dataset":{"sha256":"0"*64,"case_count":18},
                  "adaptive_plan_sha256":adaptive_summary["plan_sha256"],
                  "adaptive_generation_profile":adaptive_summary["generation_profile"]})
            with self.assertRaisesRegex(GateError,"Invalid adaptive ML-BOM linkage"):
                evidence_rows(root)
            write("ml-bom-report.json",{**checks(4),"components":{"data":4},
                  "adaptive_dataset":adaptive_summary["selected_dataset"],
                  "adaptive_plan_sha256":adaptive_summary["plan_sha256"],
                  "adaptive_generation_profile":adaptive_summary["generation_profile"]})
            # Even structurally valid adaptive observations cannot qualify below the floor.
            accepted=model["adaptive_regression"]
            model["adaptive_regression"]=adaptive.run(
                lambda prompt:json.dumps(controls.get(prompt) or {"tool":"reject","args":{}}))
            write("larger-model-report.json",model)
            with self.assertRaisesRegex(GateError,"below floor"):
                evidence_rows(root)
            model["adaptive_regression"]=accepted
            write("larger-model-report.json",model)
            # Reject otherwise valid files if one unrelated evidence report is oversized.
            write("vault-report.json",checks(101))
            with self.assertRaisesRegex(GateError,"Invalid evidence: vault-report.json"):
                evidence_rows(root)
