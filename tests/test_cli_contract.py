"""End-to-end CLI contract and demonstration tests."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "scanner.py"


class CLIContractTests(unittest.TestCase):
    def invoke(self, cwd, *args):
        return subprocess.run([sys.executable, str(SCANNER), *args], cwd=cwd,
                              capture_output=True, text=True)

    def test_clean_repository_demo(self):
        result = self.invoke(ROOT, "--path", "demo/secure_agent.py", "--mode", "enforce")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Scanned 1 file(s)", result.stdout)

    def test_vulnerable_fixture_reports_and_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            sarif = Path(tmp) / "results.sarif"
            bom = Path(tmp) / "bom.json"
            args = ("--path", "examples", "--include-ignored", "--sarif",
                    str(sarif), "--ai-bom", str(bom))
            audit = self.invoke(ROOT, *args, "--mode", "audit")
            self.assertEqual(audit.returncode, 0, audit.stderr)
            data = json.loads(sarif.read_text())
            rules = {r["ruleId"] for r in data["runs"][0]["results"]}
            self.assertTrue({"AI-NHI-001", "AI-AGT-002", "AI-PRM-003",
                             "AI-MCP-004"} <= rules, rules)
            self.assertEqual(json.loads(bom.read_text())["gate_status"], "AUDIT")
            enforce = self.invoke(ROOT, *args, "--mode", "enforce")
            self.assertEqual(enforce.returncode, 1, enforce.stderr)
            self.assertEqual(json.loads(bom.read_text())["gate_status"], "BLOCKED")

    def test_empty_scan_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.invoke(tmp, "--mode", "audit")
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("INCOMPLETE", result.stderr)

    def test_symlink_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "safe.py").write_text("x = 1\n")
            (root / "link.py").symlink_to(root / "safe.py")
            result = self.invoke(root, "--path", "link.py")
            self.assertEqual(result.returncode, 2, result.stderr)
