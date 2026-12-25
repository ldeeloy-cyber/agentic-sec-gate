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
