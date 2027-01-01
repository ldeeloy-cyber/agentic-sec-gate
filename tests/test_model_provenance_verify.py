"""Real OpenSSL Ed25519 synthetic signer tests; no vendor endorsement asserted."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from integrations.provenance.verify import VerificationError, verify


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def openssl(*args):
    return subprocess.run(["openssl", *map(str,args)], check=True,
                          capture_output=True, timeout=10).stdout


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.blobs = self.root / "blobs"
        self.blobs.mkdir(mode=0o700)
        self.private = self.root / "test-only.key"
        self.public = self.root / "test-only.pub"
        openssl("genpkey","-algorithm","ED25519","-out",self.private)
        openssl("pkey","-in",self.private,"-pubout","-out",self.public)
        self.key_pin = sha(openssl("pkey","-pubin","-in",self.public,"-outform","DER"))
        self.artifacts = [b"synthetic config", b"synthetic weight bytes", b"synthetic dataset"]
        self.digests = [sha(x) for x in self.artifacts]
        for raw, digest in zip(self.artifacts, self.digests):
            (self.blobs / ("sha256-"+digest)).write_bytes(raw)
        layers = [{"digest":"sha256:"+digest,"size":len(raw),"mediaType":"application/test"}
                  for raw,digest in zip(self.artifacts[:2],self.digests[:2])]
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps({"schemaVersion":2,"config":layers[0],"layers":[layers[1]]}))
        self.statement = self.root / "statement.json"
        self.signature = self.root / "signature.bin"
        self.value = {"schema_version":1,"publisher":"synthetic-reviewer",
                      "model":"test:1","manifest_sha256":sha(self.manifest.read_bytes()),
                      "layers":[{"sha256":d,"size":len(raw)} for raw,d in zip(self.artifacts[:2],self.digests[:2])],
                      "datasets":[{"sha256":self.digests[2],"size":len(self.artifacts[2]),"purpose":"training-claimed"}]}
        self.sign()

    def sign(self, raw=None):
        self.statement.write_bytes(raw if raw is not None else json.dumps(self.value).encode())
        openssl("pkeyutl","-sign","-inkey",self.private,"-rawin","-in",self.statement,"-out",self.signature)

    def verify(self, **kwargs):
        args = {"statement_path":self.statement,"signature_path":self.signature,"public_key_path":self.public,
                "key_sha256":self.key_pin,"publisher":"synthetic-reviewer","model":"test:1",
                "manifest_path":self.manifest,"blob_directory":self.blobs}
        return verify(**{**args,**kwargs})

    def test_valid_real_signature_and_artifact_bytes(self):
        report = self.verify()
        self.assertEqual(report["status"],"VERIFIED_AGAINST_CONFIGURED_KEY")
        self.assertEqual(report["verified_layer_count"],2)
        self.assertEqual(report["verified_dataset_count"],1)
        self.assertEqual(report["training_provenance"],"not-independently-verified")
        self.assertNotIn("synthetic weight bytes",json.dumps(report))
        self.assertNotIn(str(self.root),json.dumps(report))

    def test_tampered_statement_or_signature(self):
        original = self.statement.read_bytes()
        self.statement.write_bytes(original+b" ")
        with self.assertRaises(VerificationError):
            self.verify()
        self.statement.write_bytes(original)
        sig = self.signature.read_bytes()
        self.signature.write_bytes(bytes([sig[0]^1])+sig[1:])
        with self.assertRaises(VerificationError):
            self.verify()

    def test_wrong_key_pin_and_authority(self):
        with self.assertRaises(VerificationError):
            self.verify(key_sha256="0"*64)
        with self.assertRaises(VerificationError):
            self.verify(publisher="another-company")
        with self.assertRaises(VerificationError):
            self.verify(model="other:1")

    def test_wrong_signer_even_with_matching_attacker_pin(self):
        other_key = self.root / "different.key"
        other_pub = self.root / "different.pub"
        openssl("genpkey","-algorithm","ED25519","-out",other_key)
        openssl("pkey","-in",other_key,"-pubout","-out",other_pub)
        other_pin = sha(openssl("pkey","-pubin","-in",other_pub,"-outform","DER"))
        with self.assertRaises(VerificationError):
            self.verify(public_key_path=other_pub,key_sha256=other_pin)
        with self.assertRaises(VerificationError):
            self.verify(public_key_path=other_pub)

    def test_signed_inventory_does_not_match_manifest(self):
        self.value["layers"].pop()
        self.sign()
        with self.assertRaises(VerificationError):
            self.verify()

    def test_manifest_weight_and_dataset_tampering(self):
        original = self.manifest.read_bytes()
        self.manifest.write_bytes(original+b" ")
        with self.assertRaises(VerificationError):
            self.verify()
        self.manifest.write_bytes(original)
        for i in (1,2):
            blob = self.blobs / ("sha256-"+self.digests[i])
            blob.write_bytes(b"X"*len(self.artifacts[i]))
            with self.assertRaises(VerificationError):
                self.verify()
            blob.write_bytes(self.artifacts[i])

    def test_dataset_scope_can_be_unknown_not_fake(self):
        self.value["datasets"] = []
        self.sign()
        report = self.verify()
        self.assertEqual(report["verified_dataset_count"],0)
        self.assertEqual(report["training_provenance"],"not-independently-verified")

    def test_signed_duplicate_schema_and_unsafe_blob_path(self):
        raw = json.dumps(self.value).encode()
        self.sign(raw.replace(b'"schema_version": 1',b'"schema_version": 1, "schema_version": 1'))
        with self.assertRaises(VerificationError):
            self.verify()
        self.sign()
        original = self.blobs/("sha256-"+self.digests[1])
        moved = self.root/"copy"
        original.replace(moved)
        original.symlink_to(moved)
        with self.assertRaises(VerificationError):
            self.verify()

    def make_evaluation_binding(self):
        from ai_ml_bom import build_bom,manifest_inventory
        from integrations.provenance import supplier_binding as binding
        from unittest.mock import patch
        self.dataset={"sha256":"d"*64,"case_count":2}
        manifest=self.value["manifest_sha256"]
        inventory={"model":"test:1","manifest_sha256":manifest,
                   "layers":manifest_inventory("test:1",self.manifest.read_bytes(),manifest),
                   "evaluation_dataset":self.dataset}
        self.observed={"status":"PASSED","model":"test:1","manifest_sha256":manifest,"inventory":inventory}
        self.bom=build_bom([inventory])
        self.observed_path=self.root/"model-report.json";self.bom_path=self.root/"bom.json"
        self.run_path=self.root/"run-report.json"
        self.run={"schema_version":1,"status":"PASSED","source_sha":"a"*40,
                  "workflow_sha":"b"*40,"run_id":"123","inputs_sha256":{},"bom_sha256":""}
        # The production inventory remains the three pinned models. This
        # disposable mapping exists only for the synthetic test manifest.
        patcher=patch.dict(binding.OBSERVED_MODELS,{"test:1":("model-report.json",manifest,self.dataset)},clear=True)
        patcher.start();self.addCleanup(patcher.stop)
        self.write_evaluation()

    def write_evaluation(self):
        self.observed_path.write_bytes(json.dumps(self.observed).encode())
        self.bom_path.write_bytes(json.dumps(self.bom).encode())
        self.run["inputs_sha256"]["model-report.json"]=sha(self.observed_path.read_bytes())
        self.run["bom_sha256"]=sha(self.bom_path.read_bytes())
        self.run_path.write_bytes(json.dumps(self.run).encode())
        self.run_pin=sha(self.run_path.read_bytes())

    def binding(self,**kwargs):
        from integrations.provenance.supplier_binding import bind
        args=dict(run_report_path=self.run_path,run_report_sha256=self.run_pin,source="a"*40,
                  workflow="b"*40,run_id="123",model_report_path=self.observed_path,bom_path=self.bom_path,
                  statement_path=self.statement,signature_path=self.signature,public_key_path=self.public,
                  key_sha256=self.key_pin,publisher="synthetic-reviewer",model="test:1",
                  manifest_path=self.manifest,blob_directory=self.blobs)
        return bind(**{**args,**kwargs})

    def test_supplier_binding_exact_observed_bom_and_signature(self):
        self.make_evaluation_binding()
        prior=self.bom_path.read_bytes()
        result=self.binding()
        self.assertEqual(result["status"],"SIGNED_ARTIFACT_BOUND_TO_PINNED_EVALUATION")
        self.assertEqual(result["observed_bom_sha256"],sha(prior))
        self.assertEqual(result["run_report_sha256"],self.run_pin)
        self.assertEqual(result["manifest_sha256"],self.value["manifest_sha256"])
        self.assertEqual(result["verified_layer_count"],2)
        self.assertEqual(result["signed_training_claim_count"],1)
        self.assertEqual(result["training_provenance"],"not-independently-verified")
        self.assertFalse(result["production_acceptance"])
        self.assertFalse(result["historical_bom_modified"])
        self.assertEqual(self.bom_path.read_bytes(),prior)
        self.assertNotIn(str(self.root),json.dumps(result))

    def test_supplier_binding_wrong_run_and_tampered_evidence(self):
        self.make_evaluation_binding()
        for kwargs in ({"source":"c"*40},{"workflow":"c"*40},{"run_id":"124"},
                       {"run_report_sha256":"0"*64},{"key_sha256":"0"*64},{"publisher":"wrong"}):
            with self.subTest(kwargs=kwargs),self.assertRaises(VerificationError):self.binding(**kwargs)
        for path in (self.run_path,self.observed_path,self.bom_path):
            raw=path.read_bytes();path.write_bytes(raw+b" ")
            with self.subTest(path=path.name),self.assertRaises(VerificationError):self.binding()
            path.write_bytes(raw)

    def test_supplier_binding_rehashed_wrong_inventory_and_bom_link(self):
        import copy
        self.make_evaluation_binding()
        original=copy.deepcopy(self.observed);bom=copy.deepcopy(self.bom)
        for mutation in ("layer","layer-type","dataset","manifest","bool-size","bom-link","bom-model","bom-hash"):
            self.observed=copy.deepcopy(original);self.bom=copy.deepcopy(bom)
            if mutation=="layer":self.observed["inventory"]["layers"][0]["sha256"]="0"*64
            elif mutation=="layer-type":self.observed["inventory"]["layers"][0]["media_type"]="other"
            elif mutation=="dataset":self.observed["inventory"]["evaluation_dataset"]["sha256"]="0"*64
            elif mutation=="manifest":self.observed["manifest_sha256"]="0"*64
            elif mutation=="bool-size":self.observed["inventory"]["layers"][0]["size"]=True
            elif mutation=="bom-link":
                entry=next(x for x in self.bom["dependencies"] if x["ref"]=="model:test:1")
                entry["dependsOn"].remove("layer:"+self.digests[0])
            elif mutation=="bom-model":
                node=next(x for x in self.bom["components"] if x["bom-ref"]=="model:test:1")
                next(x for x in node["properties"] if x["name"]=="agentic:manifest-sha256")["value"]="0"*64
            else:
                node=next(x for x in self.bom["components"] if x["bom-ref"]=="layer:"+self.digests[0])
                node["hashes"][0]["content"]="0"*64
            self.write_evaluation()
            with self.subTest(mutation=mutation),self.assertRaises(VerificationError):self.binding()

    def test_supplier_binding_validly_signed_different_manifest_is_not_evaluated(self):
        self.make_evaluation_binding()
        # Same model and authorized synthetic key, different manifest bytes.
        # Standalone signature verification passes but exact evaluation join must fail.
        raw=json.loads(self.manifest.read_bytes());raw["annotations"]={"synthetic":"different"}
        self.manifest.write_bytes(json.dumps(raw).encode())
        self.value["manifest_sha256"]=sha(self.manifest.read_bytes());self.sign()
        self.assertEqual(self.verify()["status"],"VERIFIED_AGAINST_CONFIGURED_KEY")
        with self.assertRaises(VerificationError):self.binding()

    def test_supplier_binding_missing_signed_dataset_or_model_bytes_denies(self):
        self.make_evaluation_binding()
        for digest in self.digests[1:]:
            path=self.blobs/("sha256-"+digest);original=path.read_bytes();path.write_bytes(b"x"*len(original))
            with self.assertRaises(VerificationError):self.binding()
            path.write_bytes(original)
