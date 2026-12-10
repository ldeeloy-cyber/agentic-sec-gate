import json
import os
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from gate_core import GateError

if os.name=="posix":
    from runtime_service import Boundary,Journal,Server,call,receive,send,make_gateway,peer_uid

def policy():
    return {"schema_version":1,"principals":[
        {"uid":11001,"name":"agent","tenant":"alpha","role":"agent","scopes":["balance:read","payment:simulate","rag:read"]},
        {"uid":11002,"name":"reviewer","tenant":"alpha","role":"approver","scopes":[]},
        {"uid":11003,"name":"operator","tenant":"installation","role":"operator","scopes":[]},
        {"uid":11004,"name":"other","tenant":"beta","role":"agent","scopes":["rag:read"]}]}

@unittest.skipUnless(os.name=="posix","POSIX boundary")
class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.j=Journal(self.root)
        self.addCleanup(self.j.close)
        self.b=Boundary(policy(),self.j)

    def invoke(self,uid=11001,tool="balance",args=None,**more):
        return self.b.dispatch(uid,{"op":"invoke","tool":tool,"args":args if args is not None else {"account":"alpha"},**more})

    def test_identity_and_tenant(self):
        self.assertEqual(self.invoke()["status"],"ALLOW")
        self.assertEqual(self.invoke(11004)["status"],"DENY")
        self.assertEqual(self.invoke(99999)["status"],"DENY")
        self.assertEqual(self.invoke(tenant="alpha")["status"],"DENY")
        self.assertEqual(self.b.dispatch(11001,{"op":"stop"})["status"],"DENY")

    def test_approval_and_replay(self):
        args={"account":"alpha","amount":25}
        req=self.invoke(tool="payment",args=args)
        self.assertEqual(req["status"],"APPROVAL_REQUIRED")
        row=self.b.dispatch(11002,{"op":"pending"})["pending"][0]
        approval={"op":"approve","approval_id":req["approval_id"],"fingerprint":row["fingerprint"]}
        self.assertEqual(self.b.dispatch(11001,approval)["status"],"DENY")
        self.assertEqual(self.b.dispatch(11002,approval)["status"],"APPROVED")
        self.assertEqual(self.invoke(tool="payment",args={"account":"alpha","amount":26},approval_id=req["approval_id"])["status"],"DENY")
        self.assertEqual(self.invoke(tool="payment",args=args,approval_id=req["approval_id"])["status"],"ALLOW")
        self.assertEqual(self.invoke(tool="payment",args=args,approval_id=req["approval_id"])["status"],"DENY")

    def test_stop_persists(self):
        self.assertEqual(self.b.dispatch(11003,{"op":"stop"})["status"],"STOPPED")
        self.assertEqual(Boundary(policy(),self.j).dispatch(11001,{"op":"invoke","tool":"balance","args":{"account":"alpha"}})["reason"],"service_stopped")

    def test_audit_failure_stops_execution(self):
        with patch.object(self.j,"append",side_effect=OSError("disk")):
            self.assertEqual(self.invoke()["status"],"ERROR")
        self.assertEqual(self.invoke()["reason"],"audit_unavailable")

    def test_unresolved_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            j=Journal(tmp)
            j.append({"event":"INTENT","id":"a"})
            j.close()
            with self.assertRaises(GateError):
                Journal(tmp)

    def test_journal_exclusive(self):
        with self.assertRaises(OSError):
            Journal(self.root)

    def test_journal_redaction(self):
        self.invoke()
        rows=[json.loads(x) for x in (self.root/"audit.jsonl").read_text().splitlines()]
        self.assertEqual([r["event"] for r in rows],["INTENT","RESULT"])
        self.assertNotIn("args",rows[0])
        self.assertNotIn("result",rows[1])

    def test_reject_duplicate_uid_and_root(self):
        for uid in (0,11001,os.geteuid()):
            p=policy()
            p["principals"][1]["uid"]=uid
            with self.assertRaises(GateError):
                make_gateway(p)

    def test_admission_limit(self):
        self.assertFalse(self.b.admit(99999))
        self.assertTrue(all(self.b.admit(11001) for _ in range(60)))
        self.assertFalse(self.b.admit(11001))
        self.assertTrue(self.b.admit(11002))

    def test_framing(self):
        a,b=socket.socketpair()
        with a,b:
            send(a,{"op":"pending"})
            self.assertEqual(receive(b,16384),{"op":"pending"})
            a.sendall(struct.pack("!I",16385))
            with self.assertRaises(GateError):
                receive(b,16384)

    def test_duplicate_keys_frame(self):
        a,b=socket.socketpair()
        with a,b:
            raw=b'{"op":"pending","op":"stop"}'
            a.sendall(struct.pack("!I",len(raw))+raw)
            with self.assertRaises(GateError):
                receive(b,16384)

    @unittest.skipUnless(hasattr(socket,"SO_PEERCRED"),"Linux peer credentials")
    def test_socket_kernel_identity(self):
        a,b=socket.socketpair()
        with a,b:
            self.assertEqual(peer_uid(a),os.getuid())
        path=self.root/"gate.sock"
        with Server(path,self.b) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                self.assertEqual(call(path,{"op":"invoke","tool":"balance","args":{"account":"alpha"}},expected_uid=os.getuid())["status"],"DENY")
            finally:
                server.shutdown()
                thread.join(5)

    def test_capacity_reserved_before_intent(self):
        self.j.limit=4095
        self.assertEqual(self.invoke()["status"],"ERROR")
        self.assertEqual((self.root/"audit.jsonl").stat().st_size,0)

    @unittest.skipUnless(hasattr(socket,"SO_PEERCRED"),"Linux peer credentials")
    def test_client_rejects_wrong_server_identity(self):
        path=self.root/"gate.sock"
        with Server(path,self.b) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                with self.assertRaises(GateError):
                    call(path,{"op":"pending"},expected_uid=os.getuid()+1)
            finally:
                server.shutdown()
                thread.join(5)

    def test_malformed_journal_refuses_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            j=Journal(tmp)
            os.write(j.fd,b'null\n')
            j.close()
            with self.assertRaises(GateError):
                Journal(tmp)
