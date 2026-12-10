import hashlib
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from gate_core import GateError
from exceptions import validate_exceptions, partition
from trusted_scan import scan_commit


class TrustedScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.git("init")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("commit", "--allow-empty", "-m", "base")
        self.base = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, stderr=subprocess.DEVNULL).decode().strip()

    def save(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        self.git("add", name)

    def head(self):
        self.git("commit", "-m", "candidate")
        return self.git("rev-parse", "HEAD")

    def test_candidate_policy_cannot_disable_rule(self):
        self.save("agent.py", "allow_shell = True\n")
        self.save(".agentic-sec.yml", "ignore_paths: [agent.py]\n")
        head = self.head()
        report = scan_commit(self.root, self.base, head, {})
        self.assertEqual(report["status"], "BLOCKED")
        self.assertIn(".agentic-sec.yml", report["sensitive_changes"])

    def test_only_git_blob_not_working_tree(self):
        self.save("agent.py", "allow_shell = True\n")
        head = self.head()
        (self.root / "agent.py").write_text("allow_shell = False\n")
        self.assertEqual(scan_commit(self.root, self.base, head, {})["status"], "BLOCKED")

    def test_deleted_file(self):
        self.save("agent.py", "allow_shell = True\n")
        base = self.head()
        self.git("rm", "agent.py")
        head = self.head()
        self.assertEqual(scan_commit(self.root, base, head, {})["scanned"], 0)

    def test_symlink_denied(self):
        (self.root / "link.py").symlink_to("other.py")
        self.git("add", "link.py")
        with self.assertRaises(GateError):
            scan_commit(self.root, self.base, self.head(), {})

    def test_pathspec_literal(self):
        self.save("test[1].py", "allow_shell = True\n")
        self.assertEqual(scan_commit(self.root, self.base, self.head(), {})["status"], "BLOCKED")

    def test_approved_exact_exception(self):
        self.save("agent.py", "allow_shell = True\n")
        head = self.head()
        document = {"schema_version":1, "exceptions":[{"rule_id":"AI-AGT-002","path":"agent.py","line":1,
                    "approved_by":"reviewer","ticket":"SEC-123","reason":"Isolated synthetic lab",
                    "expires_at":"2099-01-01T00:00:00Z",
                    "file_sha256":hashlib.sha256(b"allow_shell = True\n").hexdigest()}]}
        report = scan_commit(self.root, self.base, head, {}, validate_exceptions(document))
        self.assertEqual(report["status"], "PASSED")
        self.assertEqual(len(report["approved_exceptions"]), 1)
        self.save("agent.py", "allow_shell = True # changed\n")
        changed = self.head()
        self.assertEqual(scan_commit(self.root, self.base, changed, {}, validate_exceptions(document))["status"], "BLOCKED")
        document["exceptions"][0]["expires_at"] = "2020-01-01T00:00:00Z"
        self.assertEqual(scan_commit(self.root, self.base, head, {}, validate_exceptions(document))["status"], "BLOCKED")

    def test_exception_invalid_scope(self):
        with self.assertRaises(GateError):
            validate_exceptions({"schema_version":1,"exceptions":[{"rule_id":"AI-AGT-002","path":"../agent.py","line":1,
                    "approved_by":"reviewer","ticket":"SEC-123","reason":"Isolated synthetic lab",
                    "expires_at":"2099-01-01T00:00:00Z"}]})
