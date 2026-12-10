import copy
import unittest
from datetime import datetime, timezone
from pathlib import Path

from governance import assess, cyclone_inventory, provider_metadata, read_json
from gate_core import GateError

ROOT = Path(__file__).resolve().parents[1]


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.m = read_json(ROOT / "labs" / "inventory.json")
        self.r = read_json(ROOT / "labs" / "registry.json")
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def test_approved_inventory(self):
        result = assess(self.m, self.r, self.now)
        self.assertEqual(result["status"], "PASSED")
        self.assertEqual(len(result["graph"]), 2)

    def test_tool_drift(self):
        for field, value in (("description", "changed"), ("version", "2.0.0"),
                             ("digest", "sha256:" + "b"*64), ("endpoint", "https://other.invalid")):
            with self.subTest(field=field):
                m = copy.deepcopy(self.m)
                m["tools"][0][field] = value
                self.assertEqual(assess(m, self.r, self.now)["status"], "BLOCKED")

    def test_unknown_tool(self):
        self.r["tools"] = []
        self.assertEqual(assess(self.m, self.r, self.now)["findings"][0]["rule_id"], "MCP-UNAPPROVED")

    def test_identity_expiry(self):
        self.m["identities"][0]["expires_at"] = "2020-01-01T00:00:00Z"
        self.assertEqual(assess(self.m, self.r, self.now)["status"], "BLOCKED")

    def test_excess_scope(self):
        self.m["identities"][0]["permissions"].append("payment:write")
        self.assertEqual(assess(self.m, self.r, self.now)["status"], "REVIEW")

    def test_escalation(self):
        self.m["agents"][0]["permissions"].append("payment:write")
        self.assertEqual(assess(self.m, self.r, self.now)["status"], "BLOCKED")

    def test_no_wildcard(self):
        self.m["identities"][0]["permissions"] = ["*"]
        with self.assertRaises(GateError):
            assess(self.m, self.r, self.now)

    def test_no_secret_fields(self):
        self.m["identities"][0]["token"] = "synthetic"
        with self.assertRaises(GateError):
            assess(self.m, self.r, self.now)

    def test_no_plaintext_origin(self):
        self.m["tools"][0]["endpoint"] = "http://example.invalid"
        with self.assertRaises(GateError):
            assess(self.m, self.r, self.now)

    def test_cyclone_dependencies(self):
        bom = cyclone_inventory(self.m, self.r)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        refs = {c["bom-ref"] for c in bom["components"]}
        for d in bom["dependencies"]:
            self.assertIn(d["ref"], refs)
            self.assertTrue(set(d["dependsOn"]) <= refs)

    def test_provider_metadata(self):
        record = dict(self.m["identities"][0])
        del record["provider"]
        self.assertEqual(provider_metadata("vault", [record])[0]["provider"], "vault")
        record["secret"] = "synthetic"
        with self.assertRaises(GateError):
            provider_metadata("vault", [record])
