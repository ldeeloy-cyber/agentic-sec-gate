"""Test the disposable fencing harness, not PostgreSQL replication itself."""
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from gate_core import GateError
from integrations.community import postgres_ha_lab as ha


class PostgresHALabTests(unittest.TestCase):
    def test_fencing_failure_prevents_promotion(self):
        def checked(label,ok): ha.require(ok,label)
        for inspect,denied in (("true",True),("false",False)):
            with self.subTest(inspect=inspect,denied=denied),patch.object(ha,"command",side_effect=["",inspect]) as cmd:
                with self.assertRaisesRegex(GateError,"old_writer_stopped"):
                    ha.fence_and_promote("old","new",lambda:denied,lambda:True,checked,lambda:self.fail("unsafe dispatch"))
                self.assertEqual(len(cmd.call_args_list),2)
                self.assertEqual(cmd.call_args_list[-1].args[0][1],"inspect")

    def test_fenced_promotion_order(self):
        with patch.object(ha,"command",side_effect=["","false",""]) as cmd:
            checks=[]
            def checked(label,ok):
                self.assertTrue(ok)
                checks.append(label)
            ha.fence_and_promote("old","new",lambda:True,lambda:True,checked,
                                 lambda:checks.append(("gap",cmd.call_count)))
            self.assertEqual(checks,["old_writer_stopped",("gap",2)])
            self.assertEqual([c.args[0][1] for c in cmd.call_args_list],["kill","inspect","exec"])
            self.assertIn("promote",cmd.call_args_list[-1].args[0])

    def test_staged_replication_credential_and_key_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture";p.write_bytes(b"synthetic")
            with patch.object(ha,"command") as cmd:
                ha.stage("container",[(p,"replication.pgpass",0o600)],999,999)
                archive=cmd.call_args.kwargs["stdin"]
                with tarfile.open(fileobj=io.BytesIO(archive),mode="r") as f:
                    files=f.getmembers()
                    self.assertEqual(len(files),1)
                    self.assertEqual((files[0].name,files[0].uid,files[0].gid,files[0].mode),
                                     ("replication.pgpass",999,999,0o600))
                    self.assertEqual(f.extractfile(files[0]).read(),b"synthetic")
