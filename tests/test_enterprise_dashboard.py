import json
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from enterprise_dashboard import DurableReports, Introspector, recovery_copy
from gate_core import GateError

ISSUER = "https://id.example.test/realms/pilot"
AUDIENCE = "agentic-dashboard"
SECRET = "synthetic-client-secret"
TOKEN = "synthetic-access-token"
SARIF = {"version": "2.1.0", "runs": [{"results": [
    {"properties": {"severity": "HIGH"}, "message": {"text": "private-marker"}}]}]}
GOV = {"schema_version": 1, "status": "PASSED", "risk_score": 0,
       "counts": {"HIGH": 0, "MEDIUM": 0}, "agent_count": 1, "identity_count": 2, "tool_count": 3}


def claims(**changes):
    return {"active": True, "iss": ISSUER, "aud": AUDIENCE, "sub": "alice",
            "exp": 200, "token_type": "Bearer", "typ": "Bearer", **changes}


class EnterpriseDashboardTests(unittest.TestCase):
    def auth(self, result=None):
        return Introspector(ISSUER, ISSUER+"/introspect", AUDIENCE, "dashboard",
                            SECRET, transport=lambda token: result if result is not None else claims(), clock=lambda: 100)

    def test_introspection_negative_claims_and_token(self):
        for change in ({"active":1}, {"active":False}, {"iss":"https://foreign.test"},
                       {"aud":"foreign"}, {"aud":[AUDIENCE,1]}, {"exp":100}, {"exp":True},
                       {"nbf":101}, {"sub":""}, {"token_type":"Refresh"}, {"typ":"Refresh"},
                       {"typ":None}):
            with self.subTest(change=change):
                self.assertIsNone(self.auth(claims(**change)).authenticate(TOKEN))
        self.assertIsNone(self.auth().authenticate("invalid\ncredential"))
        self.assertEqual(self.auth(claims(aud=[AUDIENCE,"other"])).authenticate(TOKEN), "alice")

    def test_unsafe_identity_endpoint(self):
        for endpoint in ("http://id.example.test/token", "https://evil.test/token",
                         "https://user@id.example.test/token", ISSUER+"?foo=bar"):
            with self.subTest(endpoint=endpoint), self.assertRaises(GateError):
                Introspector(ISSUER, endpoint, AUDIENCE, "dashboard", SECRET)

    def test_provider_outage_fails_closed(self):
        def offline(token):
            raise OSError("private")
        auth = Introspector(ISSUER, ISSUER+"/introspect", AUDIENCE, "dashboard", SECRET, transport=offline)
        self.assertIsNone(auth.authenticate(TOKEN))

    def test_persisted_rbac_revoke_and_metadata_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"reports.db"
            store = DurableReports(path, ISSUER, self.auth())
            store.provision("alpha","alice","viewer",SARIF,GOV)
            store.provision("beta","bob","admin",SARIF,GOV)
            self.assertEqual(store.access(TOKEN,"alpha")["scan_total"],1)
            self.assertIsNone(store.access(TOKEN,"alpha","admin"))
            self.assertIsNone(store.access(TOKEN,"beta"))
            self.assertIsNone(store.access(TOKEN,"alpha","unknown"))
            self.assertIsNone(store.access(TOKEN,"../alpha"))
            restarted = DurableReports(path,ISSUER,self.auth())
            self.assertIsNotNone(restarted.access(TOKEN,"alpha"))
            self.assertTrue(restarted.revoke("alpha","alice"))
            self.assertIsNone(store.access(TOKEN,"alpha"))
            self.assertFalse(restarted.revoke("alpha","alice"))
            bob = DurableReports(path,ISSUER,self.auth(claims(sub="bob")))
            self.assertIsNotNone(bob.access(TOKEN,"beta","admin"))
            with sqlite3.connect(path) as db:
                events = db.execute("SELECT decision,actor_hash FROM access_events ORDER BY event_id").fetchall()
            self.assertEqual([e[0] for e in events], ["ALLOW","DENY","DENY","ALLOW","DENY","ALLOW"])
            self.assertTrue(all(len(e[1]) == 64 for e in events))
            raw = path.read_bytes()
            for private in (b"private-marker", TOKEN.encode(), SECRET.encode()):
                self.assertNotIn(private,raw)
            self.assertEqual(path.stat().st_mode & 0o777,0o600)

    def test_storage_outage_and_insecure_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/"reports.db"
            store = DurableReports(path,ISSUER,self.auth())
            store.provision("alpha","alice","viewer",SARIF,GOV)
            with sqlite3.connect(path) as db:
                db.execute("DROP TABLE access_events")
            self.assertIsNone(store.access(TOKEN,"alpha"))  # no unaudited success
            link = root/"link.db"
            link.symlink_to(path)
            with self.assertRaises(GateError):
                DurableReports(link,ISSUER,self.auth())
            path.chmod(0o644)
            with self.assertRaises(GateError):
                DurableReports(path,ISSUER,self.auth())

    def test_recovery_never_resurrects_stale_memberships(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); live=root/"live.db"; snap=root/"snapshot.db"; restored=root/"restored.db"
            store=DurableReports(live,ISSUER,self.auth())
            store.provision("alpha","alice","viewer",SARIF,GOV)
            self.assertIsNotNone(store.access(TOKEN,"alpha"))
            snapshot=recovery_copy(live,snap)
            self.assertEqual(snap.stat().st_mode&0o777,0o600)
            self.assertTrue(store.revoke("alpha","alice"))
            outcome=recovery_copy(snap,restored,expected_sha256=snapshot["sha256"])
            self.assertTrue(outcome["membership_reprovision_required"])
            self.assertEqual(restored.stat().st_mode&0o777,0o600)
            recovered=DurableReports(restored,ISSUER,self.auth())
            self.assertIsNone(recovered.access(TOKEN,"alpha"))
            with sqlite3.connect(restored) as db:
                self.assertEqual(db.execute("SELECT decision FROM access_events ORDER BY event_id").fetchall(),[("ALLOW",),("DENY",)])
                self.assertEqual(db.execute("SELECT count(*) FROM reports").fetchone(),(1,))
            with sqlite3.connect(restored) as db:
                original = db.execute("SELECT * FROM reports").fetchall()
                audit = db.execute("SELECT * FROM access_events").fetchall()
            cmd = [sys.executable, "-m", "enterprise_dashboard", "--database", str(restored),
                   "--issuer", ISSUER, "grant-membership", "--subject", "alice",
                   "--role", "viewer", "--tenant"]
            self.assertEqual(subprocess.run([*cmd,"unknown"],capture_output=True).returncode,2)
            with self.assertRaises(GateError):
                recovered.grant_membership("alpha","alice","owner")
            with self.assertRaises(GateError):
                recovered.grant_membership("alpha","invalid subject","admin")
            self.assertEqual(subprocess.run([*cmd,"alpha"],capture_output=True).returncode,0)
            with sqlite3.connect(restored) as db:
                self.assertEqual(db.execute("SELECT * FROM reports").fetchall(),original)
                self.assertEqual(db.execute("SELECT * FROM access_events").fetchall(),audit)
                self.assertEqual(db.execute("SELECT tenant,role FROM memberships").fetchall(),[("alpha","viewer")])
            self.assertEqual(recovered.access(TOKEN,"alpha")["scan_total"],1)
            self.assertIsNone(recovered.access(TOKEN,"alpha","admin"))
            self.assertIsNone(recovered.access(TOKEN,"beta"))
            self.assertIsNone(store.access(TOKEN,"alpha"))

    def test_recovery_digest_no_overwrite_and_private_file_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); live=root/"live.db"; snap=root/"snapshot.db"; restored=root/"restored.db"
            DurableReports(live,ISSUER,self.auth())
            snapshot=recovery_copy(live,snap)
            with self.assertRaises(GateError):
                recovery_copy(snap,restored,expected_sha256="0"*64)
            self.assertFalse(restored.exists())
            with self.assertRaises(FileExistsError):
                recovery_copy(live,snap)
            self.assertEqual(recovery_copy(snap,restored,expected_sha256=snapshot["sha256"])["membership_reprovision_required"],True)
            with self.assertRaises(FileExistsError):
                recovery_copy(snap,restored,expected_sha256=snapshot["sha256"])
            link=root/"link.db";link.symlink_to(snap)
            with self.assertRaises(GateError):
                recovery_copy(link,root/"link-output.db")
            snap.chmod(0o644)
            with self.assertRaises(GateError):
                recovery_copy(snap,root/"not-private.db")

    def test_recovery_schema_errors_leave_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); live=root/"live.db"; dest=root/"snapshot.db"
            DurableReports(live,ISSUER,self.auth())
            with sqlite3.connect(live) as db:
                db.execute("CREATE TABLE unexpected (value TEXT)")
            with self.assertRaises(GateError):
                recovery_copy(live,dest)
            self.assertFalse(dest.exists())

    def test_verified_tls_transport_and_redirect_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert,key = Path(tmp)/"cert.pem",Path(tmp)/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                            "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                            "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True,timeout=15)
            observed = []
            class Server(BaseHTTPRequestHandler):
                def log_message(self,*args): pass
                def do_POST(self):
                    observed.append((self.path,self.headers.get("Authorization"),
                                     parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()),
                                     self.connection.version()))
                    if self.path == "/redirect":
                        self.send_response(307)
                        self.send_header("Location","/introspect")
                        self.end_headers()
                        return
                    if self.path == "/duplicate":
                        content = b'{"active":true,"active":false}'
                    else:
                        content = json.dumps(claims(iss=issuer,exp=int(time.time())+60)).encode()
                    self.send_response(200)
                    self.send_header("Content-Type","application/json")
                    self.send_header("Content-Length",str(len(content)))
                    self.end_headers()
                    self.wfile.write(content)
            with ThreadingHTTPServer(("127.0.0.1",0),Server) as server:
                issuer = f"https://127.0.0.1:{server.server_port}"
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_2
                self.assertEqual(tls.minimum_version,ssl.TLSVersion.TLSv1_2)
                tls.load_cert_chain(cert,key)
                server.socket = tls.wrap_socket(server.socket,server_side=True)
                thread=threading.Thread(target=server.serve_forever,daemon=True)
                thread.start()
                try:
                    def auth(path, trusted=True):
                        return Introspector(issuer,issuer+path,AUDIENCE,"dashboard",SECRET,
                                            ca_file=str(cert) if trusted else None)
                    self.assertEqual(auth("/introspect").authenticate(TOKEN),"alice")
                    self.assertEqual(observed[0][2],{"token":[TOKEN],"token_type_hint":["access_token"]})
                    self.assertTrue(observed[0][1].startswith("Basic "))
                    self.assertIsNone(auth("/introspect",False).authenticate(TOKEN))
                    self.assertIsNone(auth("/redirect").authenticate(TOKEN))
                    self.assertIsNone(auth("/duplicate").authenticate(TOKEN))
                    self.assertEqual([row[0] for row in observed],["/introspect","/redirect","/duplicate"])
                    self.assertTrue(all(row[3] in ("TLSv1.2","TLSv1.3") for row in observed))
                finally:
                    server.shutdown()
                    thread.join(timeout=3)
