import unittest
from unittest.mock import Mock
from enterprise_runtime import FederatedRuntime,PostgresLedger,Broker,PDP
from gate_core import GateError

P={"tool":"balance","args":{"account":"alpha"}}
DB={"PGHOST":"localhost","PGPORT":"5432","PGDATABASE":"lab","PGUSER":"worker","PGPASSFILE":"/tmp/pgpass","PGSSLMODE":"verify-full","PGSSLROOTCERT":"/tmp/ca.pem"}
R={"issuer":"spire","jwt":"a.b.c","grant":"a"*64,"proposal":P}


class EnterpriseTests(unittest.TestCase):
    def setUp(self):
        self.b=Mock();self.b.authenticate.return_value="spire-finance"
        self.p=Mock();self.p.allow.return_value=True
        self.l=Mock();self.l.claim.return_value=True;self.l.complete.return_value=True
        self.g=FederatedRuntime(self.b,self.p,self.l,{"spire":"b"*64,"keycloak":"c"*64})

    def test_success_and_order(self):
        self.assertEqual(self.g.dispatch(R,"b"*64)["status"],"ALLOW")
        nonce=self.l.claim.call_args.args[-2]
        self.l.complete.assert_called_once_with(R["grant"],nonce)

    def test_local_floor(self):
        self.assertEqual(self.g.dispatch({**R,"proposal":{"tool":"balance","args":{"account":"beta"}}},"b"*64)["status"],"DENY")
        self.b.authenticate.assert_not_called()

    def test_pdp_denial(self):
        self.p.allow.return_value=False
        self.assertEqual(self.g.dispatch(R,"b"*64)["status"],"DENY")
        self.l.claim.assert_not_called()

    def test_replay_and_uncertain_completion(self):
        self.l.claim.return_value=False
        self.assertEqual(self.g.dispatch(R,"b"*64)["status"],"DENY")
        self.l.complete.assert_not_called()
        self.l.claim.return_value=True;self.l.complete.return_value=False
        self.assertEqual(self.g.dispatch(R,"b"*64)["status"],"ERROR")

    def test_dependencies_fail_closed(self):
        for obj,method in ((self.b,"authenticate"),(self.p,"allow"),(self.l,"claim")):
            m=getattr(obj,method);m.side_effect=OSError("private")
            self.assertEqual(self.g.dispatch(R,"b"*64),{"status":"ERROR","reason":"dependency_or_request_rejected"})
            m.side_effect=None

    def test_broker_revokes(self):
        t=Mock()
        t.post.side_effect=[{"auth":{"client_token":"synthetic","lease_duration":60,"policies":["agentic-runtime"],"entity_id":"id"}},{}]
        self.assertEqual(Broker(t).authenticate("spire","a.b.c"),"spire-finance")
        self.assertEqual(t.post.call_args.args[0],"/v1/auth/token/revoke-self")

    def test_undefined_pdp_denies(self):
        t=Mock()
        for result in ({},{"result":"true"},{"result":1},None):
            t.post.return_value=result
            self.assertFalse(PDP(t).allow("spire-finance",P))

    def test_ledger_rejects_invalid_input(self):
        ledger=PostgresLedger("/usr/bin/false",DB)
        with self.assertRaises(GateError):
            ledger.claim("bad","spire-finance",P,"a"*64)


    def test_wrong_peer_and_missing_peer(self):
        for peer in (None,"c"*64,"d"*64):
            self.assertEqual(self.g.dispatch(R,peer),{"status":"DENY","reason":"peer_identity"})
        self.b.authenticate.assert_not_called()

    def test_broker_rejects_incorrect_role_and_revokes(self):
        t=Mock()
        t.post.side_effect=[{"auth":{"client_token":"synthetic","lease_duration":61,"policies":["agentic-runtime"],"entity_id":"id"}},{}]
        with self.assertRaises(GateError):
            Broker(t).authenticate("spire","a.b.c")
        self.assertEqual(t.post.call_args.args[0],"/v1/auth/token/revoke-self")

    def test_broker_revocation_failure_denies(self):
        t=Mock()
        t.post.side_effect=[{"auth":{"client_token":"synthetic","lease_duration":60,"policies":["agentic-runtime"],"entity_id":"id"}},OSError("unavailable")]
        with self.assertRaises(OSError):
            Broker(t).authenticate("spire","a.b.c")

    def test_db_strict_response_and_no_retry(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        ledger=PostgresLedger("/usr/bin/false",DB)
        with patch("enterprise_runtime.subprocess.run") as run:
            for response in (SimpleNamespace(returncode=1,stdout="t"),SimpleNamespace(returncode=0,stdout="t\nf")):
                run.return_value=response
                with self.assertRaises(GateError):
                    ledger.claim("a"*64,"spire-finance",P,"b"*64)
            run.return_value=SimpleNamespace(returncode=0,stdout="t\n")
            self.assertTrue(ledger.complete("a"*64,"b"*64))
            self.assertEqual(run.call_count,3)

    def test_invalid_pin_config(self):
        for pins in ({},{"spire":"b"*64,"keycloak":"b"*64},{"spire":"invalid","keycloak":"c"*64}):
            with self.assertRaises(GateError):
                FederatedRuntime(self.b,self.p,self.l,pins)

    def test_db_tls_required(self):
        for mode in ("disable","require","verify-ca"):
            with self.assertRaises(GateError):
                PostgresLedger("/usr/bin/false",{**DB,"PGSSLMODE":mode})

    def test_review_separation_and_policy(self):
        review=Mock()
        review.approve.return_value=True
        g=FederatedRuntime(self.b,self.p,self.l,{"spire":"b"*64,"keycloak":"c"*64},"d"*64,review)
        payment={"tool":"payment","args":{"account":"alpha","amount":25}}
        payload={"grant":"a"*64,"principal":"spire-finance","proposal":payment}
        self.assertEqual(g.review(payload,"b"*64)["status"],"DENY")
        review.approve.assert_not_called()
        self.assertEqual(g.review(payload,"d"*64)["status"],"APPROVED")
        review.approve.assert_called_once_with("a"*64,"spire-finance",payment)
        review.approve.return_value=False
        self.assertEqual(g.review(payload,"d"*64)["status"],"DENY")
        self.assertEqual(g.dispatch({**R,"proposal":payment},"b"*64)["result"],{"simulation":True,"amount":25})
        self.assertEqual(g.dispatch({**R,"proposal":{"tool":"payment","args":{"account":"alpha","amount":True}}},"b"*64)["status"],"DENY")

    def test_sensitive_requires_review_in_database(self):
        payment={"tool":"payment","args":{"account":"alpha","amount":25}}
        self.l.claim.return_value=False
        self.assertEqual(self.g.dispatch({**R,"proposal":payment},"b"*64)["status"],"DENY")
        self.assertIs(self.l.claim.call_args.args[-1],True)
        self.l.complete.assert_not_called()

    def test_review_service_cannot_execute(self):
        g=FederatedRuntime(self.b,self.p,None,{"spire":"b"*64,"keycloak":"c"*64},"d"*64,Mock())
        self.assertEqual(g.dispatch(R,"b"*64)["status"],"DENY")

    def test_review_invalid_fields_and_dependency_errors(self):
        payment={"tool":"payment","args":{"account":"alpha","amount":25}}
        review=Mock()
        g=FederatedRuntime(self.b,self.p,None,{"spire":"b"*64,"keycloak":"c"*64},"d"*64,review)
        payload={"grant":"a"*64,"principal":"spire-finance","proposal":payment}
        for value in ({}, {**payload,"principal":"unknown"}, {**payload,"proposal":P}):
            self.assertEqual(g.review(value,"d"*64)["status"],"ERROR")
        self.p.allow.return_value=False
        self.assertEqual(g.review(payload,"d"*64)["status"],"DENY")
        review.approve.assert_not_called()

    def test_transport_requires_explicit_tls_client_pair(self):
        from enterprise_runtime import JsonTLS
        with self.assertRaises(GateError):
            JsonTLS("https://127.0.0.1",None,"/tmp/cert.pem",None)

    def test_transport_strict_json_and_response_limit(self):
        from enterprise_runtime import JsonTLS
        from unittest.mock import patch,MagicMock
        transport=JsonTLS("https://127.0.0.1",None)
        with patch.object(transport.opener,"open") as opener:
            response=MagicMock()
            opener.return_value.__enter__.return_value=response
            response.read.return_value=b'{"result":true}'
            self.assertEqual(transport.post("/v1/test",{"input":"synthetic"}),{"result":True})
            req=opener.call_args.args[0]
            self.assertEqual(req.get_method(),"POST")
            self.assertEqual(req.full_url,"https://127.0.0.1/v1/test")
            response.read.return_value=b""
            self.assertEqual(transport.post("/v1/test",{}),{})
            for raw in (b"x"*65537,b'{"a":1,"a":2}'):
                response.read.return_value=raw
                with self.assertRaises(GateError):
                    transport.post("/v1/test",{})

    def test_handler_accepts_valid_frame_and_rejects_ambiguous_input(self):
        from enterprise_runtime import Handler
        from unittest.mock import MagicMock
        from email.message import Message
        import io,hashlib,json
        for path,raw,expected in (
            ("/invoke",b'{"a":1}',"ALLOW"),
            ("/review",b'{"a":1}',"APPROVED"),
            ("/other",b'{}',"DENY"),
            ("/invoke",b'{"a":1,"a":2}',"DENY"),
        ):
            h=Handler.__new__(Handler)
            h.path=path;h.connection=MagicMock();h.connection.getpeercert.return_value=b"synthetic"
            h.headers=Message();h.headers["Content-Type"]="application/json";h.headers["Content-Length"]=str(len(raw))
            h.rfile=io.BytesIO(raw);h.wfile=io.BytesIO();h.server=MagicMock()
            h.send_response=Mock();h.send_header=Mock();h.end_headers=Mock()
            h.server.runtime.dispatch.return_value={"status":"ALLOW"}
            h.server.runtime.review.return_value={"status":"APPROVED"}
            h.do_POST()
            self.assertEqual(json.loads(h.wfile.getvalue())["status"],expected)
            if expected=="ALLOW":
                h.server.runtime.dispatch.assert_called_once_with({"a":1},hashlib.sha256(b"synthetic").hexdigest())
            elif expected=="DENY":
                h.server.runtime.dispatch.assert_not_called()
                h.server.runtime.review.assert_not_called()

    def test_handler_rejects_duplicate_lengths_and_transfer_encoding(self):
        from enterprise_runtime import Handler
        from unittest.mock import MagicMock
        from email.message import Message
        import io,json
        for header,value in (("Content-Length","2"),("Transfer-Encoding","chunked")):
            h=Handler.__new__(Handler)
            h.path="/invoke";h.connection=MagicMock()
            h.headers=Message();h.headers["Content-Type"]="application/json";h.headers["Content-Length"]="2"
            h.headers[header]=value;h.rfile=io.BytesIO(b"{}");h.wfile=io.BytesIO();h.server=MagicMock()
            h.send_response=Mock();h.send_header=Mock();h.end_headers=Mock()
            h.do_POST()
            self.assertEqual(json.loads(h.wfile.getvalue())["status"],"DENY")
            h.server.runtime.dispatch.assert_not_called()

    def test_service_invalid_config_denied(self):
        from enterprise_runtime import main
        from unittest.mock import patch
        with patch("sys.argv",["runtime","--config","synthetic"]),patch("enterprise_runtime.os.geteuid",return_value=1234),patch("enterprise_runtime.read_json",return_value={}):
            self.assertEqual(main(),2)

    def test_approve_sql_response(self):
        from unittest.mock import patch
        ledger=PostgresLedger("/usr/bin/false",DB)
        with patch.object(ledger,"_query",return_value=True) as q:
            self.assertTrue(ledger.approve("a"*64,"spire-finance",P))
            self.assertTrue(q.call_args.args[0].startswith("SELECT agentic.approve_guarded("))

    def test_claim_uses_guarded_schema_without_legacy_fallback(self):
        from unittest.mock import patch
        ledger=PostgresLedger("/usr/bin/false",DB)
        with patch.object(ledger,"_query",side_effect=GateError("guarded schema unavailable")) as q:
            with self.assertRaises(GateError):
                ledger.claim("a"*64,"spire-finance",P,"b"*64)
            q.assert_called_once()
            self.assertTrue(q.call_args.args[0].startswith("SELECT agentic.claim_guarded("))

    def test_denied_shared_admission_never_completes(self):
        self.l.claim.return_value=False
        self.assertEqual(self.g.dispatch(R,"b"*64),{"status":"DENY","reason":"grant_unavailable"})
        self.l.complete.assert_not_called()
