import json
import tempfile
import unittest
from pathlib import Path

from scanner import (
    build_ai_bom,
    build_active_rules,
    build_sarif,
    scan_file,
)


class TestAgenticSecGateV2(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = build_active_rules({})

    def test_detects_nhi_mcp_and_rag_issues(self) -> None:
        code = """API_KEY = "sk-proj-1234567890abcdef123456"
mcp_url = "http://mcp.internal.local/sse"
command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
qdrant_url = "http://localhost:6333"
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "agent.py"
            p.write_text(code, encoding="utf-8")
            findings = scan_file(p, Path(tmp), self.rules)
            rule_ids = [f["rule_id"] for f in findings]
            self.assertIn("AI-NHI-001", rule_ids)
            self.assertIn("AI-MCP-004", rule_ids)
            self.assertIn("AI-MCP-005", rule_ids)
            self.assertIn("AI-RAG-006", rule_ids)

    def test_ast_taint_tracking_and_nosec_suppression(self) -> None:
        code = """def run(user_input):
    step1 = user_input.strip()
    system_prompt = f"Rule: {step1}"
    system_message = "Safe static prompt"  # nosec: static prompt
    return system_prompt, system_message
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "taint.py"
            p.write_text(code, encoding="utf-8")
            findings = scan_file(p, Path(tmp), self.rules)
            prm_lines = [f["line"] for f in findings if f["rule_id"] == "AI-PRM-003"]
            self.assertEqual(prm_lines, [3])

    def test_sarif_and_ai_bom_generation(self) -> None:
        code = 'model = "gpt-4o"\nAPI_KEY = "sk-proj-1234567890abcdef123456"\n'
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.py"
            p.write_text(code, encoding="utf-8")
            findings = scan_file(p, Path(tmp), self.rules)

            sarif = build_sarif(findings, self.rules)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)

            bom = build_ai_bom([p], Path(tmp), findings, gate_status="BLOCKED")
            self.assertIn("gpt-4o", bom["ai_models"])
            self.assertEqual(bom["gate_status"], "BLOCKED")
            self.assertEqual(bom["findings_summary"]["total"], 1)
            self.assertEqual(bom["findings_summary"]["by_severity"]["CRITICAL"], 1)
            self.assertTrue(json.loads(json.dumps(bom)))


if __name__ == "__main__":
    unittest.main()
