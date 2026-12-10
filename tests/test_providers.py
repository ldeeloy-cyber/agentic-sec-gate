import unittest
from providers import vault_entity, conjur_host
from gate_core import GateError


class ProviderTests(unittest.TestCase):
    def test_vault_projection(self):
        def transport(url, headers):
            self.assertEqual(url, "https://vault.example.invalid/v1/identity/entity/id/abc")
            self.assertEqual(headers["X-Vault-Token"], "synthetic")
            return {"data":{"id":"abc","disabled":False,"policies":["app-read"],"metadata":{"secret":"private"}}}
        result = vault_entity("https://vault.example.invalid", "abc", "synthetic", transport)
        self.assertEqual(result["policy_names"], ["app-read"])
        self.assertNotIn("metadata", result)
        self.assertEqual(result["credential_expiry"], "unknown")

    def test_conjur_projection(self):
        def transport(url, headers):
            self.assertEqual(url, "https://conjur.example.invalid/resources/lab/host/apps%2Fdemo")
            self.assertEqual(headers["Authorization"], 'Token token="synthetic"')
            return {"id":"lab:host:apps/demo","annotations":{"secret":"private"}}
        result = conjur_host("https://conjur.example.invalid","lab","apps/demo","synthetic",transport)
        self.assertEqual(result["id"], "lab:host:apps/demo")
        self.assertNotIn("annotations", result)

    def test_invalid_origin_or_identity_never_calls_transport(self):
        def never(*args):
            self.fail("Invalid request reached transport")
        for base, entity in (("http://example.invalid","abc"),("https://example.invalid/path","abc"),
                             ("https://example.invalid","../secret"),("https://example.invalid","a/b")):
            with self.assertRaises(GateError):
                vault_entity(base,entity,"synthetic",never)

    def test_response_mismatch(self):
        with self.assertRaises(GateError):
            vault_entity("https://example.invalid","abc","synthetic",
                         lambda *_: {"data":{"id":"other","disabled":False,"policies":[]}})

    def test_transport_get_and_size_bound(self):
        import json
        from unittest.mock import MagicMock, patch
        from providers import https_json
        response=MagicMock()
        response.__enter__.return_value=response
        response.read.return_value=b'{"ok":true}'
        opener=MagicMock()
        opener.open.return_value=response
        with patch("providers.build_opener",return_value=opener):
            self.assertEqual(https_json("https://example.invalid",{"X-Vault-Token":"synthetic"}),{"ok":True})
            self.assertEqual(opener.open.call_args.args[0].get_method(),"GET")
            response.read.return_value=b"x"*1_000_001
            with self.assertRaises(GateError):
                https_json("https://example.invalid",{})
            response.read.return_value=b"invalid"
            with self.assertRaises(GateError):
                https_json("https://example.invalid",{})

    def test_redirect_rejected(self):
        from providers import NoRedirect
        with self.assertRaises(GateError):
            NoRedirect().redirect_request(None,None,None,None,None)
