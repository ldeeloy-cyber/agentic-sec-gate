"""Real synthetic Ed25519 packet tests; never external pilot evidence."""
import copy
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from integrations.provenance import pilot_admission as p
from integrations.provenance.verify import VerificationError


def digest(raw):return hashlib.sha256(raw).hexdigest()


def openssl(*args):
    return subprocess.run(["openssl",*map(str,args)],capture_output=True,check=True,timeout=10).stdout


class PilotAdmissionTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.key=self.root/"key";self.public=self.root/"public"
        openssl("genpkey","-algorithm","ED25519","-out",self.key)
        openssl("pkey","-in",self.key,"-pubout","-out",self.public)
        self.pin=digest(openssl("pkey","-pubin","-in",self.public,"-outform","DER"))
        self.plan=self.root/"plan";self.statement=self.root/"statement";self.sig=self.root/"signature"
        self.artifacts=self.root/"artifacts";self.artifacts.mkdir(mode=0o700)
        self.receipts=self.root/"receipts";self.receipts.mkdir(mode=0o700)
        self.make("multi-host-ha")

    def make(self,gate):
        self.plan_value={"schema_version":1,"scope":p.SCOPE,"gate":gate,"pilot_id":"test-only",
                         "source_commit":"a"*40,"owner":"synthetic-owner","owner_key_sha256":self.pin,
                         "run_nonce":"b"*64,
                         "thresholds":({"min_remaining_retention_seconds":100} if gate=="siem-worm" else
                            {"min_fault_domains":2,"max_rto_seconds":60,"max_rpo_seconds":0})}
        self.write_plan()
        self.value={k:self.plan_value[k] for k in ("scope","gate","pilot_id","source_commit","owner","run_nonce")}
        self.value.update(schema_version=1,plan_sha256=self.plan_pin,controls=[],
                          measurements=({"remaining_retention_seconds":100,"unauthorized_access_count":0,
                                         "unreconciled_batches":0} if gate=="siem-worm" else
                           {"fault_domains":2,"rto_seconds":60,"rpo_seconds":0,"lost_committed_grants":0,
                            "unauthorized_invocations":0}))
        for label in p.CONTROLS[gate]:
            raw=("synthetic private test: "+label).encode()
            sha=digest(raw);path=self.artifacts/("sha256-"+sha)
            path.write_bytes(raw);path.chmod(0o600)
            self.value["controls"].append({"control":label,"result":"PASSED","artifact_sha256":sha,"size_bytes":len(raw)})
        self.sign()

    def write_plan(self):
        self.plan.write_bytes(json.dumps(self.plan_value).encode())
        self.plan_pin=digest(self.plan.read_bytes())

    def sign(self):
        self.statement.write_bytes(json.dumps(self.value).encode())
        openssl("pkeyutl","-sign","-inkey",self.key,"-rawin","-in",self.statement,"-out",self.sig)

    def admit(self,**kwargs):
        args=dict(plan_path=self.plan,plan_sha256=self.plan_pin,source_commit="a"*40,
                  statement_path=self.statement,signature_path=self.sig,public_key_path=self.public,
                  key_sha256=self.pin,artifact_directory=self.artifacts)
        return p.admit(**{**args,**kwargs})

    def test_real_signatures_two_gate_contracts_never_accept_production(self):
        for gate in p.CONTROLS:
            self.make(gate)
            result=self.admit()
            self.assertEqual(result["status"],"ADMITTED_FOR_REVIEW")
            self.assertEqual(result["verified_artifact_count"],len(p.CONTROLS[gate]))
            self.assertFalse(result["production_acceptance"])
            self.assertFalse(result["independent_observation_verified"])
            self.assertTrue(result["review_required"])
            self.assertFalse(result["receipt_recorded"])
            self.assertNotIn("synthetic private test",json.dumps(result))
            self.assertNotIn(str(self.root),json.dumps(result))

    def test_pinned_plan_source_signer_nonce_and_signature(self):
        for kwargs in ({"plan_sha256":"0"*64},{"source_commit":"0"*40},{"key_sha256":"0"*64}):
            with self.subTest(kwargs=kwargs),self.assertRaises(VerificationError):self.admit(**kwargs)
        raw=self.statement.read_bytes()
        self.statement.write_bytes(raw+b" ")
        with self.assertRaises(VerificationError):self.admit()
        self.sign()
        self.plan_value["run_nonce"]="c"*64
        self.write_plan()
        with self.assertRaises(VerificationError):self.admit()
        self.value["plan_sha256"]=self.plan_pin
        self.sign()
        with self.assertRaises(VerificationError):self.admit()

    def test_control_coverage_and_signed_failure_cannot_be_admitted(self):
        original=copy.deepcopy(self.value)
        for mode in ("missing","duplicate","failed","artifact","other"):
            self.value=copy.deepcopy(original)
            if mode=="missing":self.value["controls"].pop()
            elif mode=="duplicate":self.value["controls"][1]=self.value["controls"][0]
            elif mode=="failed":self.value["controls"][0]["result"]="FAILED"
            elif mode=="artifact":self.value["controls"][1]["artifact_sha256"]=self.value["controls"][0]["artifact_sha256"]
            else:self.value["controls"][0]["control"]="unknown"
            self.sign()
            with self.subTest(mode=mode),self.assertRaises(VerificationError):self.admit()

    def test_measurements_must_match_pinned_thresholds_and_integer_types(self):
        for gate,mutations in (("multi-host-ha",(("fault_domains",1),("rto_seconds",61),
                           ("rpo_seconds",1),("unauthorized_invocations",1),("lost_committed_grants",False))),
                          ("siem-worm",(("remaining_retention_seconds",99),("unauthorized_access_count",1),
                           ("unreconciled_batches",1),("unauthorized_access_count",False)))):
            for key,value in mutations:
                self.make(gate);self.value["measurements"][key]=value;self.sign()
                with self.subTest(gate=gate,key=key),self.assertRaises(VerificationError):self.admit()
        self.make("multi-host-ha")
        self.plan_value["thresholds"]["min_fault_domains"]=1
        self.write_plan();self.value["plan_sha256"]=self.plan_pin;self.sign()
        with self.assertRaises(VerificationError):self.admit()

    def test_tampered_artifact_permissions_and_symlink_denied(self):
        a=self.value["controls"][0]
        path=self.artifacts/("sha256-"+a["artifact_sha256"])
        original=path.read_bytes()
        path.write_bytes(b"x"*len(original))
        with self.assertRaises(VerificationError):self.admit()
        path.write_bytes(original);path.chmod(0o644)
        with self.assertRaises(VerificationError):self.admit()
        path.chmod(0o600)
        moved=self.root/"moved";path.rename(moved);path.symlink_to(moved)
        with self.assertRaises(VerificationError):self.admit()
        path.unlink();moved.rename(path)
        self.artifacts.chmod(0o755)
        with self.assertRaises(VerificationError):self.admit()

    def test_rehashed_plan_alone_cannot_change_scope(self):
        self.plan_value["scope"]="production"
        self.write_plan();self.value["plan_sha256"]=self.plan_pin;self.value["scope"]="production";self.sign()
        with self.assertRaises(VerificationError):self.admit()

    def test_atomic_receipt_rejects_replay_even_across_plans(self):
        receipt=self.admit(receipt_directory=self.receipts)
        self.assertTrue(receipt["receipt_recorded"])
        self.assertFalse(receipt["production_acceptance"])
        name="nonce-"+digest(bytes.fromhex(self.plan_value["run_nonce"]))+".json"
        path=self.receipts/name
        raw=path.read_bytes()
        self.assertEqual(json.loads(raw),receipt)
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        self.assertNotIn(self.plan_value["run_nonce"],raw.decode())
        self.assertNotIn("synthetic private test",raw.decode())
        with self.assertRaises(VerificationError):self.admit(receipt_directory=self.receipts)
        self.make("siem-worm")  # a distinct, signed plan, same nonce
        with self.assertRaises(VerificationError):self.admit(receipt_directory=self.receipts)
        self.assertEqual(path.read_bytes(),raw)
        self.plan_value["run_nonce"]="c"*64;self.write_plan()
        self.value.update(run_nonce="c"*64,plan_sha256=self.plan_pin);self.sign()
        self.assertTrue(self.admit(receipt_directory=self.receipts)["receipt_recorded"])
        self.assertEqual(len(list(self.receipts.iterdir())),2)

    def test_failed_signature_or_unsafe_registry_writes_nothing(self):
        self.statement.write_bytes(self.statement.read_bytes()+b" ")
        with self.assertRaises(VerificationError):self.admit(receipt_directory=self.receipts)
        self.assertEqual(list(self.receipts.iterdir()),[])
        self.sign()
        self.receipts.chmod(0o755)
        with self.assertRaises(VerificationError):self.admit(receipt_directory=self.receipts)
        self.receipts.chmod(0o700)
        link=self.root/"linked-registry";link.symlink_to(self.receipts,target_is_directory=True)
        with self.assertRaises(VerificationError):self.admit(receipt_directory=link)
        with self.assertRaises(VerificationError):self.admit(receipt_directory=self.artifacts)
        self.assertEqual(list(self.receipts.iterdir()),[])

    def test_existing_receipt_symlink_is_not_replaced_or_followed(self):
        target=self.root/"outside";target.write_bytes(b"untouched")
        name="nonce-"+digest(bytes.fromhex(self.plan_value["run_nonce"]))+".json"
        path=self.receipts/name;path.symlink_to(target)
        with self.assertRaises(VerificationError):self.admit(receipt_directory=self.receipts)
        self.assertTrue(path.is_symlink())
        self.assertEqual(target.read_bytes(),b"untouched")
        self.assertEqual(list(self.receipts.iterdir()),[path])

    def test_two_concurrent_admissions_only_one_receipt(self):
        def run():
            try:return self.admit(receipt_directory=self.receipts)
            except VerificationError:return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(lambda _:run(),range(2)))
        self.assertEqual(sum(x is not None for x in outcomes),1)
        files=list(self.receipts.iterdir());self.assertEqual(len(files),1)
        self.assertEqual(json.loads(files[0].read_bytes()),next(x for x in outcomes if x))
