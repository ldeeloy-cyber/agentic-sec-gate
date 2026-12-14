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
