import json
import tempfile
import unittest
from pathlib import Path

from scanner import build_active_rules, build_sarif, scan_file
from gate_core import GateError


class DetectionTests(unittest.TestCase):
    def scan(self, code, suffix=".py"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ("fixture" + suffix)
            path.write_text(code)
            return scan_file(path, Path(tmp), build_active_rules({}))

    def rules(self, code, suffix=".py"):
        return {f["rule_id"] for f in self.scan(code, suffix)}

    def test_branch_join(self):
        self.assertIn("AI-PRM-003", self.rules(
            "def run(user_input, flag):\n    data = 'safe'\n    if flag:\n        data = user_input\n    system_prompt = data\n"))

    def test_direct_return_summary(self):
        self.assertIn("AI-PRM-003", self.rules(
            "def forward(x):\n    return x\nsystem_prompt = forward(input())\n"))

    def test_keyword_and_role_sinks(self):
        self.assertIn("AI-PRM-003", self.rules("agent(instructions=input())\n"))
        self.assertIn("AI-PRM-003", self.rules("messages = [{'role':'system','content':input()}]\n"))

    def test_clean_interpolation_and_get(self):
        self.assertNotIn("AI-PRM-003", self.rules(
            "constant = {'x': 'trusted'}\nsystem_prompt = f'{constant.get(\"x\")}'\n"))

    def test_safe_reassignment(self):
        self.assertNotIn("AI-PRM-003", self.rules(
            "user_input = 'trusted literal'\nsystem_prompt = user_input\n"))

    def test_pinned_mcp(self):
        code = json.dumps({"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@1.2.3"]}}})
        self.assertNotIn("AI-MCP-005", self.rules(code, ".json"))

    def test_unpinned_mcp_and_http(self):
        code = "mcpServers:\n  fs:\n    command: npx\n    args: ['-y', '@modelcontextprotocol/server-filesystem']\n    url: http://example.invalid/mcp\n"
        self.assertTrue({"AI-MCP-004","AI-MCP-005"} <= self.rules(code, ".yaml"))

    def test_uvx_pins(self):
        from detection import unpinned_runner
        self.assertFalse(unpinned_runner("uvx", ["--from", "mcp-tool==1.2.3", "mcp-tool"]))
        self.assertTrue(unpinned_runner("uvx", ["mcp-tool"]))

    def test_invalid_manifest(self):
        with self.assertRaises(GateError):
            self.scan("{invalid", ".json")

    def test_fingerprint_deterministic(self):
        findings = self.scan("allow_shell = True\n")
        a = build_sarif(findings, build_active_rules({}))
        b = build_sarif(findings, build_active_rules({}))
        self.assertEqual(a["runs"][0]["results"][0]["partialFingerprints"],
                         b["runs"][0]["results"][0]["partialFingerprints"])
