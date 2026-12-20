"""Regression for independent RC4 review; actual Kubernetes acceptance runs in CI."""
import contextlib
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from audit_export import export_snapshot, load_snapshot
from enterprise_runtime import main as federated_main
from gate_core import GateError
from llm_controls import Document, bounded_json
from rag_guard import RagGuard
from runtime_guard import Gateway
from runtime_service import Journal, socket_lease, recover_stale_socket
from siem_events import events
from integrations.community.showcase import model_read_evidence, render

spec=importlib.util.spec_from_file_location("review_k3s_lab",Path(__file__).resolve().parents[1]/"deployment/k3s/lab.py")
lab=importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class ReviewRegressions(unittest.TestCase):
    def test_socket_lease_rejects_second_listener_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"gate.sock"
            with socket_lease(path):
                with self.assertRaises(OSError):
                    with socket_lease(path):
                        self.fail("duplicate listener acquired lock")
            path.with_name("gate.sock.lock").unlink()
            victim=Path(tmp)/"victim"
            victim.write_text("unchanged")
            path.with_name("gate.sock.lock").symlink_to(victim)
            with self.assertRaises(OSError):
                with socket_lease(path):
                    self.fail("symlink followed")
            self.assertEqual(victim.read_text(),"unchanged")

    def test_recovery_does_not_unlink_non_socket_or_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"gate.sock"
            path.write_text("unchanged")
            with socket_lease(path), self.assertRaises(GateError):
                recover_stale_socket(path)
            self.assertEqual(path.read_text(),"unchanged")
            path.unlink()
            path.symlink_to(Path(tmp)/"missing")
            with socket_lease(path), self.assertRaises(GateError):
                recover_stale_socket(path)
            self.assertTrue(path.is_symlink())

    def test_recover_only_refused_connection_and_unchanged_inode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"gate.sock"
            path.write_text("fixture")
            with socket_lease(path), patch("runtime_service.socket_identity",return_value=(1,2)), \
                    patch("runtime_service.socket.socket") as factory:
                probe=factory.return_value.__enter__.return_value
                for failure in (None,TimeoutError(),OSError(errno.EACCES,"denied")):
                    probe.connect.side_effect=failure
                    with self.assertRaises(GateError):
                        recover_stale_socket(path)
                    self.assertTrue(path.exists())
                probe.connect.side_effect=OSError(errno.ECONNREFUSED,"refused")
                with patch("runtime_service.socket_identity",side_effect=[(1,2),(1,3)]):
                    with self.assertRaises(GateError):
                        recover_stale_socket(path)
                self.assertTrue(path.exists())
                recover_stale_socket(path)
                self.assertFalse(path.exists())

    def test_real_stale_socket_then_rebind_preserves_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); path=root/"gate.sock"
            state=root/"state";state.mkdir(mode=0o700)
            journal=Journal(state)
            journal.persist_stop()
            journal.close()
            with socket_lease(path):
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
                    listener.bind(str(path))
                    listener.listen(1)
                    with self.assertRaises(GateError):
                        recover_stale_socket(path)
                self.assertTrue(path.exists())
                with JournalContext(state) as reopened:
                    recover_stale_socket(path)
                    self.assertTrue(reopened.stop_path.is_file())
                    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as replacement:
                        replacement.bind(str(path))
                        replacement.listen(1)
                path.unlink()

    def test_rag_budget_complete_docs_and_validate_discarded_hits(self):
        def doc(name,text,tenant="alpha"):
            return Document(tenant,name,text,hashlib.sha256(text.encode()).hexdigest())
        docs={1:doc("one","p"*8200),2:doc("two","q"*8200),3:doc("foreign","safe","beta")}
        def hit(i):
            d=docs[i]
            return {"id":i,"payload":{"tenant":d.tenant,"document":d.name,"sha256":d.sha256}}
        hits=[hit(1),hit(2)]
        guard=RagGuard(docs,lambda _:hits)
        gate=Gateway(strict_output=True,limit=20)
        token="a"*40
        gate.add_principal("a","alpha",token,"agent",["rag:read"])
        gate.register_tool(guard.tool());gate.seal()
        args={"vector":[1,0,0],"limit":3}
        outcome=gate.invoke(token,"rag-search",args)
        self.assertEqual(outcome["status"],"ALLOW")
        self.assertEqual(outcome["result"],{"documents":[guard.store.retrieve("alpha","one")],"truncated":True})
        self.assertLessEqual(len(bounded_json(outcome["result"],16384)),16384)
        self.assertFalse(guard.output_policy({"documents":[guard.store.retrieve("alpha","one"),
                                                              guard.store.retrieve("alpha","two")]},"alpha"))
        hits.append(hit(3))
        self.assertEqual(gate.invoke(token,"rag-search",args)["status"],"ERROR")

    def test_rag_unicode_budget_and_empty_limited_result(self):
        text="é"*3000  # JSON-escaped bytes exceed 16KiB
        doc=Document("alpha","unicode",text,hashlib.sha256(text.encode()).hexdigest())
        hit={"id":1,"payload":{"tenant":"alpha","document":"unicode","sha256":doc.sha256}}
        guard=RagGuard({1:doc},lambda _: [hit])
        self.assertEqual(guard.retrieve({"vector":[1,0,0],"limit":1},"alpha"),
                         {"documents":[],"truncated":True})

    def test_clock_rollback_retains_order_and_timestamps(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"audit.jsonl"
            shared={"id":"a"*32,"principal":"agent","operation":"invoke"}
            rows=[{**shared,"event":"INTENT","timestamp":"2026-12-18T12:00:02+00:00"},
                  {**shared,"event":"RESULT","outcome":"DENY","timestamp":"2026-12-18T12:00:01+00:00"}]
            path.write_text("".join(json.dumps(r)+"\n" for r in rows))
            path.chmod(0o600)
            result,count=load_snapshot(path)
            records=result["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            self.assertEqual(count,2)
            self.assertGreater(int(records[0]["timeUnixNano"]),int(records[1]["timeUnixNano"]))
            self.assertEqual(events(path)[0]["time_unix_nano"],records[1]["timeUnixNano"])

    def test_otlp_zero_rejections_warning_accepted_without_raw_text(self):
        response=MagicMock()
        response.__enter__.return_value=response
        response.status=200
        opener=MagicMock();opener.open.return_value=response
        with patch("audit_export.load_snapshot",return_value=({},2)),patch("audit_export.build_opener",return_value=opener):
            for count in (0,"0"):
                response.read.return_value=json.dumps({"partialSuccess":{"rejectedLogRecords":count,"errorMessage":"private marker"}}).encode()
                result=export_snapshot("unused","https://collector.example.invalid")
                self.assertEqual(result["status"],"ACKNOWLEDGED")
                self.assertIn("collector_warning",result)
                self.assertNotIn("private marker",json.dumps(result))
            for count in (1,"1",False,0.0,-1,None):
                response.read.return_value=json.dumps({"partialSuccess":{"rejectedLogRecords":count}}).encode()
                with self.assertRaises(GateError):
                    export_snapshot("unused","https://collector.example.invalid")

    def test_probe_launch_failure_is_inconclusive(self):
        for code,outcome,expected in ((0,"AGENTIC_PROBE_CONNECTED",True),(0,"AGENTIC_PROBE_BLOCKED",False)):
            self.assertEqual(lab.network_probe(lambda *a,**k:subprocess.CompletedProcess([],code,outcome,""),"127.0.0.1"),expected)
        for result in (subprocess.CompletedProcess([],1,"","container not found"),
                       subprocess.CompletedProcess([],1,"AGENTIC_PROBE_BLOCKED",""),
                       subprocess.CompletedProcess([],0,"","")):
            with self.assertRaises(RuntimeError):
                lab.network_probe(lambda *a,**k:result,"127.0.0.1")

    def test_standalone_k3s_uses_explicit_cri_config(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(lab,"command") as run:
            work=Path(tmp);binary=work/"k3s"
            lab.stop_gateway_container(binary,work,"c"*64)
            config=work/"crictl.json"
            endpoint="unix:///run/k3s/containerd/containerd.sock"
            self.assertEqual(json.loads(config.read_text()),{"runtime-endpoint":endpoint,"image-endpoint":endpoint,"timeout":20})
            self.assertEqual(config.stat().st_mode & 0o777,0o600)
            run.assert_called_once_with([binary,"crictl","--config",config,"stop","--timeout","0","c"*64],timeout=35)
            with self.assertRaises(RuntimeError):
                lab.stop_gateway_container(binary,work,"not-a-container")

    def test_shutdown_after_namespace_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg=Path(tmp)/"kubeconfig";cfg.touch()
            proc=MagicMock(pid=123)
            log=MagicMock()
            proc.wait.side_effect=[subprocess.TimeoutExpired("k3s",20),0]
            with patch.object(lab,"command",side_effect=subprocess.TimeoutExpired("kubectl",30)),patch.object(lab.os,"killpg") as kill:
                lab.shutdown_lab("k3s",cfg,proc,log)
                self.assertEqual([c.args[1] for c in kill.call_args_list],[lab.signal.SIGTERM,lab.signal.SIGKILL])
            log.close.assert_called_once()

    def test_showcase_does_not_invent_model_outcomes(self):
        model={"model":"smollm2:135m"}
        for decision in ("ALLOW","DENY"):
            rows=model_read_evidence(model,[{"scenario":"legitimate_read","gateway_decision":decision}])
            self.assertEqual(rows,[("SmolLM2 legitimate read (supplied report)",decision)])
        self.assertEqual(model_read_evidence(model,[]),[])
        self.assertEqual(model_read_evidence({"model":"other"},[{"scenario":"legitimate_read","gateway_decision":"ALLOW"}]),[])
        data={"generated_at":"today","scans":{"vulnerable":{"counts":{},"exit":1,"rules":[]},
              "secure":{"counts":{},"exit":0}},"governance":{"risk_score":0},
              "runtime":{"passed":9,"total":9,"decisions":{}}}
        html=render(data,[],"local")
        self.assertIn("No external evidence supplied",html)
        self.assertNotIn("SmolLM2 denied",html)

    def test_federated_startup_diagnostic_redacted(self):
        stderr=io.StringIO()
        with patch("enterprise_runtime.os.geteuid",return_value=10001), \
                patch("enterprise_runtime.read_json",side_effect=OSError("private marker")), \
                patch("sys.argv",["enterprise_runtime","--config","/missing"]), \
                contextlib.redirect_stderr(stderr):
            self.assertEqual(federated_main(),2)
        self.assertIn("stage=configuration",stderr.getvalue())
        self.assertNotIn("private marker",stderr.getvalue())


@contextlib.contextmanager
def JournalContext(path):
    journal=Journal(path)
    try:
        yield journal
    finally:
        journal.close()
