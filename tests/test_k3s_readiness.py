"""Static local PV contract; live Kubernetes acceptance is separate."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("k3s_lab",Path(__file__).resolve().parents[1]/"deployment/k3s/lab.py")
lab=importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def bound():
    return {"items":[{"metadata":{"name":f"data-runtime-{i}"},
                      "spec":{"volumeName":f"agentic-local-{i}","storageClassName":lab.STORAGE_CLASS},
                      "status":{"phase":"Bound"}} for i in range(2)]}


class K3sStorageTests(unittest.TestCase):
    def test_static_storage_exact_claims_and_node(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            objects=lab.storage_objects(root)["items"]
            self.assertEqual(objects[0]["provisioner"],"kubernetes.io/no-provisioner")
            self.assertEqual(objects[0]["volumeBindingMode"],"WaitForFirstConsumer")
            for i,pv in enumerate(objects[1:]):
                spec=pv["spec"]
                self.assertEqual(spec["claimRef"],{"namespace":"agentic-lab","name":f"data-runtime-{i}"})
                self.assertEqual(spec["local"]["path"],str(root/f"replica-{i}"))
                self.assertEqual(spec["persistentVolumeReclaimPolicy"],"Retain")
                self.assertEqual(spec["nodeAffinity"]["required"]["nodeSelectorTerms"][0]["matchExpressions"][0]["values"],[lab.NODE])

    def test_reject_relative_and_symlink(self):
        with self.assertRaises(RuntimeError):
            lab.storage_objects("relative")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            real=root/"real";real.mkdir()
            link=root/"link";link.symlink_to(real)
            with self.assertRaises(RuntimeError):
                lab.storage_objects(link)

    def test_expected_bindings(self):
        self.assertEqual(lab.claim_bindings(bound()),{"data-runtime-0":"agentic-local-0","data-runtime-1":"agentic-local-1"})

    def test_wrong_duplicate_missing_and_unbound_claims(self):
        for case in ("swap","duplicate","missing","pending","class"):
            a=bound()
            if case=="swap": a["items"][0]["spec"]["volumeName"]="agentic-local-1"
            elif case=="duplicate": a["items"][1]=copy.deepcopy(a["items"][0])
            elif case=="missing": a["items"].pop()
            elif case=="pending": a["items"][0]["status"]["phase"]="Pending"
            else: a["items"][0]["spec"]["storageClassName"]="other"
            with self.subTest(case=case), self.assertRaises(RuntimeError):
                lab.claim_bindings(a)

    def test_workload_claim_and_fsgroup_contract(self):
        import json
        workload=json.loads((lab.HERE/"workloads.json").read_text())
        sts=next(x for x in workload["items"] if x["kind"]=="StatefulSet")["spec"]
        self.assertEqual(sts["volumeClaimTemplates"][0]["spec"]["storageClassName"],lab.STORAGE_CLASS)
        self.assertEqual(sts["template"]["spec"]["securityContext"]["fsGroupChangePolicy"],"OnRootMismatch")
        self.assertEqual(sts["replicas"],2)
