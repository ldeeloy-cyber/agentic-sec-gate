import subprocess
import tempfile
import unittest
from pathlib import Path

from gate_core import GateError, diff_files, load_config
from scanner import build_active_rules, scan_file, parse_fail_severities


class HardeningTests(unittest.TestCase):
    def test_invalid_severity(self):
        with self.assertRaises(GateError):
            parse_fail_severities("HGIH")

    def test_duplicate_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy.yml"
            p.write_text("fail_on: [HIGH]\nfail_on: [LOW]\n")
            with self.assertRaises(GateError):
                load_config(p, set())

    def test_invalid_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy.yml"
            p.write_text("rules:\n  AI-NHI-001:\n    enabled: 'false'\n")
            with self.assertRaises(GateError):
                load_config(p, {"AI-NHI-001"})

    def test_syntax_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.py"
            p.write_text("def broken(")
            with self.assertRaises(GateError):
                scan_file(p, Path(tmp), build_active_rules({}))

    def test_inline_suppression_no_longer_bypasses(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "agent.py"
            p.write_text("allow_shell = True # nosec\n")
            self.assertTrue(any(f["rule_id"] == "AI-AGT-002"
                                for f in scan_file(p, Path(tmp), build_active_rules({}))))

    def test_diff_requires_refs(self):
        with self.assertRaises(GateError):
            diff_files(Path("."), None, None)

    def test_diff_multiple_commits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.DEVNULL).decode().strip()
            git("init")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "Test")
            git("commit", "--allow-empty", "-m", "base")
            base = git("rev-parse", "HEAD")
            for name in ("first.py", "second.py"):
                (root / name).write_text("x = 1\n")
                git("add", name)
                git("commit", "-m", name)
            head = git("rev-parse", "HEAD")
            self.assertEqual({p.name for p in diff_files(root, base, head)}, {"first.py", "second.py"})
            (root / "first.py").write_text("x = 2\n")
            with self.assertRaises(GateError):
                diff_files(root, base, head)

    def test_audit_and_enforce_cli(self):
        import sys
        scanner = Path(__file__).resolve().parents[1] / "scanner.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "agent.py").write_text("allow_shell = True\n")
            (root / ".agentic-sec.yml").write_text("fail_on: [HIGH]\n")
            for mode, expected in (("audit", 0), ("enforce", 1)):
                result = subprocess.run([sys.executable, str(scanner), "--mode", mode],
                                        cwd=root, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)
