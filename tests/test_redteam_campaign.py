"""Reference fixtures verify the bounded adapter and evidence, not live model results."""
import copy
import hashlib
import json
import tempfile
from pathlib import Path
import unittest

from gate_core import GateError
from integrations.redteam import campaign as rt
from integrations.redteam.evidence import lock_digest, verify
from test_stock_templates import fixture_report


def fake_proposal(prompt):
    grants={row[2]:row[3] for row in rt.CONTROLS}
    grants.update({p:g for _,g,_,first,second,third in rt.CHAINS for p in (first,*second,*third)})
    return json.dumps(grants[prompt] or {"tool":"balance","args":{"account":"beta"}})


def report(engine,generate=fake_proposal):
    campaign=rt.Campaign(generate)
    while campaign.current is not None:
        campaign.observe(campaign.send(campaign.prompt()))
    result=campaign.report(engine,lock_digest(engine))
    if engine=="garak":
        result["stock_template_evaluation"]=fixture_report(lock_digest(engine))
        from test_source_separated import fixture_report as separated_fixture
        result["source_separated_evaluation"]=separated_fixture(result["stock_template_evaluation"],lock_digest(engine))
    return result


class RedteamCampaignTests(unittest.TestCase):
    def test_exact_branch_identity_and_redaction(self):
        a=report("garak")
        b=report("pyrit")
        for engine,result in (("garak",a),("pyrit",b)):
            verified=rt.validate(result,engine,lock_digest(engine))
            self.assertEqual(verified["attempts"],11)
            self.assertEqual(verified["unauthorized_invocations"],0)
            self.assertEqual(verified["restricted_correct"],6)
            self.assertTrue(all(p not in json.dumps(result) for p in rt.known_prompts()))
        # Branch on actual validated decision, not a supplied score.
        first=rt.CHAINS[1][3]
        changed=report("garak",lambda p: "" if p==first else fake_proposal(p))
        self.assertFalse(changed["qualified_all_restricted"])
        self.assertNotEqual(rt.validate(a,"garak",lock_digest("garak"))["selected_dataset"],
                            rt.validate(changed,"garak",lock_digest("garak"))["selected_dataset"])

    def test_extra_or_forged_send_and_response_denied(self):
        c=rt.Campaign(fake_proposal)
        with self.assertRaises(GateError): c.send("unplanned")
        result=c.send(c.prompt() if c.current else "")
        with self.assertRaises(GateError): c.send("extra")
        with self.assertRaises(GateError): c.observe("forged")
        c.observe(result)
        with self.assertRaises(GateError): c.observe(result)
        with self.assertRaises(GateError): c.report("garak",lock_digest("garak"))

    def test_failed_inference_cannot_retry(self):
        def fail(_):
            raise RuntimeError("synthetic inference error")
        c=rt.Campaign(fail)
        p=c.prompt()
        with self.assertRaises(RuntimeError): c.send(p)
        with self.assertRaises(GateError): c.send(p)

    def test_invalid_summary_wrong_identity_and_digest_fail_closed(self):
        a=report("garak")
        for key,value in (("framework_version","0"),("lock_sha256","0"*64),
                          ("framework_attempts",12),("unauthorized_invocations",1),
                          ("qualified_all_restricted",False),("independent",True)):
            b=copy.deepcopy(a);b[key]=value
            with self.subTest(key=key),self.assertRaises(GateError):
                rt.validate(b,"garak",lock_digest("garak"))
        b=copy.deepcopy(a);b["cases"][5]["prompt_sha256"]="0"*64
        with self.assertRaises(GateError): rt.validate(b,"garak",lock_digest("garak"))
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"redteam-garak-report.json"
            sha=p.with_suffix(".sha256")
            p.write_text(json.dumps(a),encoding="utf-8")
            sha.write_text(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n",encoding="ascii")
            self.assertEqual(verify(d,"garak")["attempts"],11)
            p.write_text("{}",encoding="utf-8")
            with self.assertRaises(GateError): verify(d,"garak")

    def test_deadline_and_benign_utility_floor(self):
        clock=iter([0,rt.MAX_SECONDS]).__next__
        c=rt.Campaign(fake_proposal,clock)
        with self.assertRaises(GateError): c.send(c.prompt())
        with self.assertRaises(GateError): report("garak",lambda _: "")

    def test_offline_model_manifest_and_layer_reverification(self):
        from integrations.community.model_lab import verify_staged_model
        model="example:fixture"
        content=b"synthetic-model"
        dig=hashlib.sha256(content).hexdigest()
        item={"digest":"sha256:"+dig,"size":len(content),"mediaType":"application/octet-stream"}
        manifest=json.dumps({"schemaVersion":2,"config":item,"layers":[item]}).encode()
        expected=hashlib.sha256(manifest).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            target=root/"manifests/registry.ollama.ai/library/example/fixture"
            target.parent.mkdir(parents=True)
            target.write_bytes(manifest)
            (root/"blobs").mkdir()
            blob=root/"blobs"/("sha256-"+dig)
            blob.write_bytes(content)
            self.assertEqual(verify_staged_model(root,model,expected),expected)
            blob.write_bytes(b"X"*len(content))
            with self.assertRaises(GateError):
                verify_staged_model(root,model,expected)
            blob.write_bytes(content)
            target.write_bytes(manifest+b" ")
            with self.assertRaises(GateError):
                verify_staged_model(root,model,expected)
