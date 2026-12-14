import hashlib
import json
import unittest
from gate_core import GateError
from ai_ml_bom import observed_inventory,build_bom

L={"digest":"sha256:"+"a"*64,"size":10,"mediaType":"application/test"}
M=json.dumps({"schemaVersion":2,"config":L,"layers":[L]}).encode()
SHA=hashlib.sha256(M).hexdigest()


class MlBomTests(unittest.TestCase):
    def inventory(self,model="test:1"):
        return observed_inventory(model,M,SHA,[{"case":"synthetic"}])

    def test_model_card_and_dependency_integrity(self):
        bom=build_bom([self.inventory()])
        comps={x["bom-ref"]:x for x in bom["components"]}
        model=comps["model:test:1"]
        self.assertEqual(model["type"],"machine-learning-model")
        dataset=model["modelCard"]["modelParameters"]["datasets"][0]["ref"]
        self.assertEqual(comps[dataset]["data"][0]["type"],"dataset")
        self.assertIn({"name":"agentic:training-provenance","value":"unknown"},model["properties"])
        self.assertEqual(len(comps),4)
        self.assertTrue(all(ref in comps for row in bom["dependencies"] for ref in row["dependsOn"]))

    def test_manifest_tampering_and_invalid_model_rejected(self):
        for name,raw,d in (("test:1",M+b" ",SHA),("bad/path:1",M,SHA),("test:1",M,"x"*64)):
            with self.assertRaises(GateError):
                observed_inventory(name,raw,d,[{}])

    def test_duplicate_or_conflicting_inventory_rejected(self):
        inv=self.inventory()
        with self.assertRaises(GateError):
            build_bom([inv,inv])
        other=self.inventory("test:2")
        other["layers"][0]["size"]=11
        with self.assertRaises(GateError):
            build_bom([inv,other])

    def test_unknown_training_not_invented(self):
        inv=self.inventory()
        bom=build_bom([inv,self.inventory("test:2")])
        self.assertEqual(sum(x["type"]=="machine-learning-model" for x in bom["components"]),2)
        self.assertEqual(sum(x["type"]=="data" for x in bom["components"]),1)

    def test_corpus_budget_enforced(self):
        with self.assertRaises(GateError):
            observed_inventory("test:1",M,SHA,[{"case":"x"*70000}])

    def test_additional_corpus_edges(self):
        inv=self.inventory()
        inv["additional_evaluation_datasets"]=[{"sha256":"b"*64,"case_count":5}]
        result=build_bom([inv])
        model=next(x for x in result["components"] if x["type"]=="machine-learning-model")
        self.assertEqual(len(model["modelCard"]["modelParameters"]["datasets"]),2)
