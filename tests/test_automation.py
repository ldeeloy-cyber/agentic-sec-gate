import unittest
from remediation import propose
from security_lab import run_lab
from gate_core import GateError


class AutomationTests(unittest.TestCase):
    def test_proposal_is_review_only(self):
        result = propose("allow_shell = True\n")
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        self.assertIn("+allow_shell = False", result["patch"])
        self.assertTrue(result["scanner_improved"])

    def test_safe_code_unchanged(self):
        self.assertEqual(propose("allow_shell = False\n")["status"], "NO_VALIDATED_PROPOSAL")

    def test_does_not_edit_unrelated_boolean(self):
        result = propose("enabled = True\n")
        self.assertEqual(result["edits"], 0)

    def test_unicode_offsets(self):
        result = propose("name = 'café'; allow_shell = True\n")
        self.assertIn("allow_shell = False", result["patch"])

    def test_no_execution(self):
        result = propose("raise RuntimeError('not executed')\nallow_shell = True\n")
        self.assertEqual(result["status"], "REVIEW_REQUIRED")

    def test_invalid_source(self):
        with self.assertRaises(GateError):
            propose("def invalid(")

    def test_lab(self):
        report = run_lab()
        self.assertEqual(report["passed"], report["total"])
        self.assertEqual(report["total"], 9)
