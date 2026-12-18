import os
import stat
import tempfile
import unittest
from pathlib import Path

from gate_core import GateError
from integrations.community.lab_credentials import private_pgpass, memory_credentials


@unittest.skipUnless(os.name == "posix", "Linux lab only")
class LabCredentialsTests(unittest.TestCase):
    def test_private_before_use_and_collision_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = private_pgpass(tmp, "5432", "worker", "a"*48)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.read_text(), "127.0.0.1:5432:postgres:worker:"+"a"*48+"\n")
            with self.assertRaises(FileExistsError):
                private_pgpass(tmp, "5432", "worker", "b"*48)
            self.assertIn("a"*48, path.read_text())

    def test_symlinks_shared_directory_and_invalid_fields_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root/"target"
            target.write_text("unchanged")
            (root/"worker.pgpass").symlink_to(target)
            with self.assertRaises(FileExistsError):
                private_pgpass(root, "5432", "worker", "a"*48)
            self.assertEqual(target.read_text(), "unchanged")
            with self.assertRaises(GateError):
                private_pgpass(root, "5432", "../worker", "a"*48)
            root.chmod(0o755)
            with self.assertRaises(GateError):
                private_pgpass(root, "5432", "auditor", "a"*48)

    def test_tmpfs_cleanup_on_failure(self):
        if not Path("/proc/self/mountinfo").exists():
            self.skipTest("Linux mount metadata required")
        with self.assertRaisesRegex(RuntimeError, "simulated"):
            with memory_credentials() as root:
                path = private_pgpass(root, "5432", "worker", "b"*48)
                self.assertTrue(path.exists())
                raise RuntimeError("simulated")
        self.assertFalse(root.exists())
