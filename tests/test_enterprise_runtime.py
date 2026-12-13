import unittest
from unittest.mock import Mock
from enterprise_runtime import FederatedRuntime,PostgresLedger,Broker,PDP
from gate_core import GateError

P={"tool":"balance","args":{"account":"alpha"}}
R={"issuer":"spire","jwt":"a.b.c","grant":"a"*64,"proposal":P}


class EnterpriseTests(unittest.TestCase):
    def setUp(self):
        self.b=Mock();self.b.authenticate.return_value="spire-finance"
        self.p=Mock();self.p.allow.return_value=True
        self.l=Mock();self.l.claim.return_value=True;self.l.complete.return_value=True
        self.g=FederatedRuntime(self.b,self.p,self.l)

    def test_success_and_order(self):
        self.assertEqual(self.g.dispatch(R)["status"],"ALLOW")
        nonce=self.l.claim.call_args.args[-1]
        self.l.complete.assert_called_once_with(R["grant"],nonce)

    def test_local_floor(self):
        self.assertEqual(self.g.dispatch({**R,"proposal":{"tool":"balance","args":{"account":"beta"}}})["status"],"DENY")
        self.b.authenticate.assert_not_called()

    def test_pdp_denial(self):
        self.p.allow.return_value=False
        self.assertEqual(self.g.dispatch(R)["status"],"DENY")
        self.l.claim.assert_not_called()

    def test_replay_and_uncertain_completion(self):
        self.l.claim.return_value=False
        self.assertEqual(self.g.dispatch(R)["status"],"DENY")
        self.l.complete.assert_not_called()
        self.l.claim.return_value=True;self.l.complete.return_value=False
        self.assertEqual(self.g.dispatch(R)["status"],"ERROR")

    def test_dependencies_fail_closed(self):
        for obj,method in ((self.b,"authenticate"),(self.p,"allow"),(self.l,"claim")):
            m=getattr(obj,method);m.side_effect=OSError("private")
            self.assertEqual(self.g.dispatch(R),{"status":"ERROR","reason":"dependency_or_request_rejected"})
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
        ledger=PostgresLedger("/usr/bin/false",{})
        with self.assertRaises(GateError):
            ledger.claim("bad","spire-finance",P,"a"*64)
