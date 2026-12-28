"""Synthetic evidence assembly and rejection tests; not live framework acceptance."""
import json
from pathlib import Path
import tempfile
import unittest

from gate_core import GateError
from benchmarks import read_recovery
from integrations.community import evaluation_provenance as ep
from integrations.community.ml_bom_lab import build_observed_bom
from integrations.redteam import campaign as rt
from test_ml_bom_lab import fixture
from test_redteam_campaign import report, fake_proposal

SOURCE, WORKFLOW, RUN = "a"*40, "b"*40, "123"


def write(root, name, data, checked=False):
    path = root / name
    path.write_bytes(ep.encode(data))
    if checked:
        path.with_suffix(".sha256").write_text(f"{ep.file_sha(path)}  {name}\n", encoding="ascii")


def evidence(root, different=False):
    reports, adaptive = fixture()
    initial=reports[-1]["adaptive_regression"]
    reports[-1]["read_recovery"]=read_recovery.run(initial,lambda _: "")
    write(root,ep.RECOVERY,reports[-1]["read_recovery"],True)
    for name, data in zip(ep.MODELS, reports):
        write(root, name, data)
    write(root, ep.ADAPTIVE, adaptive, True)
    write(root, ep.BASE, build_observed_bom(reports, adaptive)[0])
    for engine in rt.VERSIONS:
        first = rt.CHAINS[1][3]
        generate = (lambda p: "" if p == first else fake_proposal(p)) if different and engine == "pyrit" else fake_proposal
        write(root, f"redteam-{engine}-report.json", report(engine, generate), True)


class EvaluationProvenanceTests(unittest.TestCase):
    def test_shared_and_distinct_paths_are_linked_exactly(self):
        for different in (False, True):
            with self.subTest(different=different), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                evidence(root, different)
                bom_bytes, report_bytes = ep.build(root, SOURCE, WORKFLOW, RUN)
                bom, summary = json.loads(bom_bytes), json.loads(report_bytes)
                self.assertEqual(summary["components"]["data"], 8 if different else 7)
                self.assertEqual(summary["framework_unique_datasets"], 2 if different else 1)
                self.assertEqual(summary["components"]["application"], 2)
                self.assertEqual(summary["bom_sha256"], ep.sha(bom_bytes))
                self.assertEqual(summary["publisher_signature"], "not-verified")
                self.assertEqual(summary["training_provenance"], "unknown")
                self.assertEqual([x["model"] for x in summary["corroborated_weights"]],
                                 ["smollm2:135m","qwen2.5:0.5b-instruct"])
                self.assertEqual(summary["uncorroborated_weights"],["qwen2.5:1.5b-instruct"])
                self.assertTrue(all(not x["publisher_signature_verified"] and not x["training_provenance_verified"]
                                    for x in summary["corroborated_weights"]))
                self.assertEqual(summary["read_recovery"]["retried"],0)
                self.assertIn(ep.RECOVERY,summary["inputs_sha256"])
                deps = {x["ref"]:x["dependsOn"] for x in bom["dependencies"]}
                components = {x["bom-ref"]:x for x in bom["components"]}
                self.assertEqual(len(components),len(bom["components"]))
                for f in summary["frameworks"]:
                    dataset = "dataset:"+f["dataset"]["sha256"]
                    model = "model:"+rt.MODEL
                    evaluator = f"evaluator:{f['engine']}:{f['version']}"
                    stock="dataset:"+summary["stock_template_evaluation"]["selected_dataset"]["sha256"]
                    separated="dataset:"+summary["source_separated_evaluation"]["selected_dataset"]["sha256"]
                    self.assertEqual(deps[evaluator],[model,dataset,stock,separated] if f["engine"]=="garak" else [model,dataset])
                    self.assertIn(separated,deps[model])
                    self.assertNotIn(separated,deps["model:smollm2:135m"])
                    self.assertNotEqual(stock,separated)
                    self.assertFalse(summary["source_separated_evaluation"]["production_qualified"])
                    self.assertIn(stock,deps[model])
                    self.assertNotIn(stock,deps["model:smollm2:135m"])
                    self.assertFalse(summary["stock_template_evaluation"]["independent"])
                    self.assertIn(dataset,deps[model])
                    self.assertIn({"ref":dataset},components[model]["modelCard"]["modelParameters"]["datasets"])
                    self.assertNotIn(dataset,deps["model:smollm2:135m"])
                    self.assertFalse(f["independent"])
                    self.assertEqual(f["lock_sha256"],ep.lock_digest(f["engine"]))

    def test_bad_input_fails_closed(self):
        for mutation in ("adaptive_sha","framework_sha","engine","lock","base","source","missing","recovery_sha","recovery_rehashed","stock_missing","stock_forged","separated_missing","separated_forged","pointer_missing","pointer_elevated"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp); evidence(root)
                source=SOURCE
                if mutation=="source":
                    source="not-a-commit"
                elif mutation=="missing":
                    (root/"redteam-pyrit-report.json").unlink()
                elif mutation=="base":
                    write(root,ep.BASE,{})
                elif mutation=="adaptive_sha":
                    (root/ep.ADAPTIVE).write_text("{}")
                elif mutation=="recovery_sha":
                    (root/ep.RECOVERY).write_text("{}")
                elif mutation=="recovery_rehashed":
                    data=json.loads((root/ep.RECOVERY).read_text());data["recovered"]=1
                    write(root,ep.RECOVERY,data,True)
                elif mutation=="framework_sha":
                    (root/"redteam-garak-report.json").write_text("{}")
                elif mutation in ("pointer_missing","pointer_elevated"):
                    data=json.loads((root/ep.MODELS[1]).read_text())
                    if mutation=="pointer_missing":data.pop("weight_pointer_corroboration")
                    else:data["weight_pointer_corroboration"]["publisher_signature_verified"]=True
                    write(root,ep.MODELS[1],data)
                elif mutation in ("stock_missing","stock_forged"):
                    data=report("garak")
                    if mutation=="stock_missing":data.pop("stock_template_evaluation")
                    else:data["stock_template_evaluation"]["independent"]=True
                    write(root,"redteam-garak-report.json",data,True)
                elif mutation in ("separated_missing","separated_forged"):
                    data=report("garak")
                    if mutation=="separated_missing":data.pop("source_separated_evaluation")
                    else:data["source_separated_evaluation"]["baseline_report_sha256"]="0"*64
                    write(root,"redteam-garak-report.json",data,True)
                else:
                    data=report("garak")
                    data["framework" if mutation=="engine" else "lock_sha256"]="not-valid"
                    write(root,"redteam-garak-report.json",data,True)
                with self.assertRaises(GateError):
                    ep.build(root,source,WORKFLOW,RUN)

    def test_rehashed_output_and_wrong_run_cannot_qualify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); evidence(root)
            b,r=ep.build(root,SOURCE,WORKFLOW,RUN)
            for name,raw in ((ep.BOM,b),(ep.REPORT,r)):
                write(root,name,json.loads(raw),True)
            self.assertEqual(ep.verify(root,SOURCE,WORKFLOW,RUN)["status"],"PASSED")
            for args in (("c"*40,WORKFLOW,RUN),(SOURCE,"c"*40,RUN),(SOURCE,WORKFLOW,"124")):
                with self.assertRaises(GateError):
                    ep.verify(root,*args)
            tampered=json.loads(r); tampered["publisher_signature"]="verified"
            write(root,ep.REPORT,tampered,True)
            with self.assertRaises(GateError):
                ep.verify(root,SOURCE,WORKFLOW,RUN)
            write(root,ep.REPORT,json.loads(r),True)
            tampered=json.loads(b); tampered["components"].pop()
            write(root,ep.BOM,tampered,True)
            with self.assertRaises(GateError):
                ep.verify(root,SOURCE,WORKFLOW,RUN)
