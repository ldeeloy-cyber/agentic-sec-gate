"""Control the live lab orchestration without treating a mock as real IdP evidence."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from integrations.community.dashboard_idp_lab import acceptance


class DashboardIdpLabTests(unittest.TestCase):
    def test_all_positive_negative_and_outage_controls_required(self):
        online=True
        class FixtureIdp:
            def __init__(self, issuer, endpoint, audience, client, credential, ca_file=None):
                self.issuer=issuer
                self.trusted=ca_file is not None
            def authenticate(self, token):
                if not online or not self.trusted:
                    return None
                return {"finance.example.signature":"finance-subject",
                        "other.example.signature":"other-subject"}.get(token)
        with tempfile.TemporaryDirectory() as tmp, patch("integrations.community.dashboard_idp_lab.Introspector",FixtureIdp):
            labels=[]
            def require(label, value):
                self.assertTrue(value,label)
                labels.append(label)
            check_outage=acceptance(Path(tmp),"https://id.example.test/realms/test",Path(tmp)/"ca.pem",
                                    "synthetic-only","finance.example.signature",
                                    "other.example.signature","foreign.example.signature",require)
            self.assertEqual(len(labels),15)
            online=False
            check_outage()
            self.assertEqual(len(labels),16)
            self.assertEqual(labels[-1],"dashboard_live_idp_outage_denied")
