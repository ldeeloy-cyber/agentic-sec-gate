"""Local helper regressions only; the real Postgres/worker drill runs in CI."""
import os
import signal
import subprocess
import sys
import threading
import time
import unittest

from gate_core import GateError
from integrations.community.failover_lab import kill_after_claim


class FailoverHelperTests(unittest.TestCase):
    def worker(self):
        p = subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"],
                             start_new_session=True)
        def clean():
            if p.poll() is None:
                os.killpg(p.pid,signal.SIGKILL)
                p.wait(timeout=5)
        self.addCleanup(clean)
        return p

    def test_kill_isolated_worker_and_require_transport_loss(self):
        p = self.worker()
        def invoke():
            p.wait(timeout=5)
            raise ConnectionResetError("synthetic transport loss")
        self.assertTrue(kill_after_claim(p,invoke,lambda:"CLAIMED"))
        self.assertEqual(p.returncode,-signal.SIGKILL)

    def test_early_response_is_not_failover_evidence(self):
        p = self.worker()
        with self.assertRaises(GateError):
            kill_after_claim(p,lambda:{"status":"ALLOW"},lambda:"READY",deadline_seconds=.2)
        self.assertIsNone(p.poll())

    def test_missing_claim_does_not_kill_worker(self):
        p = self.worker()
        with self.assertRaises(GateError):
            kill_after_claim(p,lambda:time.sleep(.3),lambda:"READY",deadline_seconds=.1)
        self.assertIsNone(p.poll())

    def test_unisolated_process_rejected(self):
        p = subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"])
        self.addCleanup(lambda:(p.terminate(),p.wait(timeout=5)) if p.poll() is None else None)
        with self.assertRaises(GateError):
            kill_after_claim(p,lambda:None,lambda:"CLAIMED")
        self.assertIsNone(p.poll())
