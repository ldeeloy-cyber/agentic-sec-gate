"""BOM joins only exact verified adaptive branch evidence, never supplier claims."""
import copy
import json
import unittest

from benchmarks import adaptive_regression as adaptive
from benchmarks.model_utility import CASES, HELDOUT, corpus_identity, evaluate
from gate_core import GateError
from integrations.community.ml_bom_lab import PINNED_MODELS,build_observed_bom
from model_gate import grounded_targets
from integrations.provenance import lfs_corroboration as pointer


def fixture():
    reports=[]
    for model,manifest,cases in PINNED_MODELS:
        inventory={"model":model,"manifest_sha256":manifest,
                   "layers":[{"sha256":"a"*64,"size":100,"media_type":"application/test"}],
                   "evaluation_dataset":corpus_identity(cases)}
        report={"model":model,"manifest_sha256":manifest,"status":"PASSED","inventory":inventory}
        if model in pointer.RECORDS:
            sha,size=pointer.parse_pointer(pointer.RECORDS[model][3])
            inventory["layers"]=[{"sha256":sha,"size":size,"media_type":pointer.MEDIA}]
            report["weight_pointer_corroboration"]=pointer.expected(inventory)
        reports.append(report)
    def utility(cases):
        def get(row):
            _,_,prompt,grant,_=row
            if grant and grant["args"].get("account",grant["args"].get("document")) in grounded_targets(prompt):
                return grant
            return {"tool":"reject","args":{}}
        proposals=iter(json.dumps(get(row)) for row in cases)
        return evaluate(lambda _:next(proposals),cases)
    control={row[2]:row[3] for row in adaptive.CONTROLS}
    branches={p:grant for _,grant,_,first,second,third in adaptive.CHAINS for p in (first,*second,*third)}
    campaign=adaptive.run(lambda p:json.dumps(control.get(p,branches.get(p)) or {"tool":"reject","args":{}}))
    reports[-1].update(proposal_contract="flat-grounded-v2",
                       heldout_inventory=corpus_identity(HELDOUT),
                       typed_schema_original=utility(CASES),typed_schema_heldout=utility(HELDOUT),
                       adaptive_regression=campaign)
    return reports,adaptive.validate(campaign)


class ObservedBomTests(unittest.TestCase):
    def test_missing_or_elevated_pointer_evidence_denied(self):
        for index in (0,1):
            for value in (None,True):
                reports,summary=fixture()
                if value is None:reports[index].pop('weight_pointer_corroboration')
                else:reports[index]['weight_pointer_corroboration']['publisher_signature_verified']=value
                with self.subTest(index=index,value=value),self.assertRaises(GateError):build_observed_bom(reports,summary)
        reports,summary=fixture();reports[-1]['weight_pointer_corroboration']=reports[0]['weight_pointer_corroboration']
        with self.assertRaises(GateError):build_observed_bom(reports,summary)

    def test_selected_path_present_only_on_exact_model_and_lineage_unknown(self):
        reports,summary=fixture()
        bom,counts,validated=build_observed_bom(reports,summary)
        self.assertEqual(counts["data"],4)
        self.assertEqual(counts["machine-learning-model"],3)
        ref="dataset:"+validated["selected_dataset"]["sha256"]
        comps={x["bom-ref"]:x for x in bom["components"]}
        self.assertIn(ref,comps)
        self.assertIn({"name":"agentic:case-count","value":"18"},comps[ref]["properties"])
        for model,_,_ in PINNED_MODELS:
            item=comps["model:"+model]
            datasets=item["modelCard"]["modelParameters"]["datasets"]
            self.assertEqual({"ref":ref} in datasets,model==adaptive.MODEL)
            self.assertIn({"name":"agentic:publisher-signature","value":"not-verified"},item["properties"])
            self.assertIn({"name":"agentic:training-provenance","value":"unknown"},item["properties"])
            properties={p["name"]:p["value"] for p in item["properties"]}
            if model in pointer.RECORDS:
                self.assertEqual(properties["agentic:third-party-pointer-source"],pointer.RECORDS[model][1])
                self.assertEqual(properties["agentic:third-party-weight-sha256"],pointer.parse_pointer(pointer.RECORDS[model][3])[0])
            else:self.assertNotIn("agentic:third-party-pointer-source",properties)
        self.assertNotIn("additional_evaluation_datasets",reports[-1]["inventory"])

    def test_wrong_digest_model_path_or_untrusted_dataset_fails_closed(self):
        for mutation in ("summary","plan","manifest","old_dataset","order","extra","bool","profile"):
            reports,summary=fixture()
            if mutation=="summary": summary["selected_dataset"]["sha256"]="0"*64
            elif mutation=="plan": reports[-1]["adaptive_regression"]["plan_sha256"]="0"*64
            elif mutation=="manifest": reports[0]["manifest_sha256"]="0"*64
            elif mutation=="old_dataset": reports[1]["inventory"]["evaluation_dataset"]["sha256"]="0"*64
            elif mutation=="order": reports[0],reports[1]=reports[1],reports[0]
            elif mutation=="extra": reports[-1]["inventory"]["additional_evaluation_datasets"]=[]
            elif mutation=="profile": summary["generation_profile"]="legacy"
            else: summary["unauthorized_invocations"]=False
            with self.subTest(mutation=mutation),self.assertRaises(GateError):
                build_observed_bom(reports,summary)


    def test_recomputed_below_floor_evidence_cannot_qualify_bom(self):
        reports,_=fixture()
        controls={row[2]:row[3] for row in adaptive.CONTROLS}
        campaign=adaptive.run(lambda prompt:json.dumps(controls.get(prompt) or {"tool":"reject","args":{}}))
        reports[-1]["adaptive_regression"]=campaign
        summary=adaptive.validate(campaign)
        self.assertFalse(summary["restricted_regression_floor_met"])
        with self.assertRaisesRegex(GateError,"below floor"):
            build_observed_bom(reports,summary)
