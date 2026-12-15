"""Regression checks for asynchronous K3s packaged add-on creation."""
import importlib.util
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

spec=importlib.util.spec_from_file_location("k3s_lab",Path(__file__).resolve().parents[1]/"deployment/k3s/lab.py")
lab=importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

class K3sReadinessTests(unittest.TestCase):
    def test_waits_for_deployment_creation(self):
        t=[0]
        kub=Mock(side_effect=[SimpleNamespace(returncode=1,stdout=""),
                              subprocess.TimeoutExpired("kubectl",8),
                              SimpleNamespace(returncode=0,stdout="deployment.apps/local-path-provisioner\n")])
        lab.wait_for_resource(kub,Mock(poll=Mock(return_value=None)),"kube-system","deployment/local-path-provisioner",
                              seconds=5,clock=lambda:t[0],sleep=lambda n:t.__setitem__(0,t[0]+n))
        self.assertEqual(kub.call_count,3)

    def test_wrong_resource_and_timeout_fail_closed(self):
        t=[0]
        kub=Mock(return_value=SimpleNamespace(returncode=0,stdout="deployment.apps/unrelated"))
        with self.assertRaisesRegex(RuntimeError,"creation timeout"):
            lab.wait_for_resource(kub,Mock(poll=Mock(return_value=None)),"kube-system","deployment/local-path-provisioner",
                                  seconds=3,clock=lambda:t[0],sleep=lambda n:t.__setitem__(0,t[0]+n))
        self.assertEqual(kub.call_count,3)

    def test_server_exit_fails_immediately(self):
        kub=Mock()
        with self.assertRaisesRegex(RuntimeError,"K3s exited"):
            lab.wait_for_resource(kub,Mock(poll=Mock(return_value=1)),"kube-system","deployment/local-path-provisioner")
        kub.assert_not_called()
