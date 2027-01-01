"""Synthetic assessment and credential-policy regressions; live replication is separate."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gate_core import GateError
from integrations.community import postgres_ha_probe as ha


def pair():
    p={"role":ha.ROLE,"observer_safe":True,"read_only":"on","in_recovery":False,
       "sync_commit":"remote_apply","system_id":"7294561234567","tls":{"ssl":True,"version":"TLSv1.3"},
       "wal_lsn":"0/1000","senders":[{"application_name":"replica","state":"streaming","sync_state":"sync",
       "ssl":True,"version":"TLSv1.2"}],"receiver":None}
    s={**deepcopy(p),"in_recovery":True,"wal_lsn":"0/0F00","senders":[],
       "receiver":{"status":"streaming","sender_host":"primary","sender_port":5432}}
    return p,s


class ProbeTests(unittest.TestCase):
    def test_sample_report_and_lag_boundary(self):
        p,s=pair()
        r=ha.assess(p,s,"replica","primary",5432,256)
        self.assertEqual(r["observed_replay_lag_bytes"],256)
        self.assertIn("fault domains",r["scope"])
        self.assertNotIn(p["system_id"],str(r))
        s["wal_lsn"]="0/2000"
        self.assertEqual(ha.assess(p,s,"replica","primary",5432,0)["observed_replay_lag_bytes"],0)
        s["wal_lsn"]="0/0F00"
        with self.assertRaises(GateError):ha.assess(p,s,"replica","primary",5432,255)

    def test_invalid_roles_tls_cluster_and_receiver(self):
        changes=((0,"role","postgres"),(0,"observer_safe",False),(0,"read_only","off"),
                 (1,"in_recovery",False),(1,"system_id","999"),(0,"sync_commit","on"),
                 (1,"tls",{"ssl":False,"version":"TLSv1.3"}),(1,"wal_lsn","NaN"),
                 (1,"receiver",{"status":"streaming","sender_host":"wrong","sender_port":5432}))
        for idx,key,value in changes:
            p,s=pair();(p,s)[idx][key]=value
            with self.subTest(key=key),self.assertRaises(GateError):ha.assess(p,s,"replica","primary",5432,256)

    def test_synchronous_sender_must_be_unique_and_tls(self):
        for field,value in (("ssl",False),("state","catchup"),("sync_state","async"),("version","TLSv1.1")):
            p,s=pair();p["senders"][0][field]=value
            with self.subTest(field=field),self.assertRaises(GateError):ha.assess(p,s,"replica","primary",5432,256)
        p,s=pair();p["senders"]*=2
        with self.assertRaises(GateError):ha.assess(p,s,"replica","primary",5432,256)

    def test_endpoint_private_credential_and_explicit_read_only_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);ca=root/"ca";ca.write_text("certificate")
            password=root/"pass";password.write_text("fixture");password.chmod(0o600)
            ep=ha.Endpoint("primary",5432,str(ca),str(password))
            env=ep.environment()
            self.assertEqual(env["PGUSER"],ha.ROLE)
            self.assertEqual(env["PGSSLMODE"],"verify-full")
            self.assertNotIn("PGPASSWORD",env)
            self.assertIn("default_transaction_read_only=on",env["PGOPTIONS"])
            with patch.object(ha,"snapshot") as query,self.assertRaises(GateError):
                ha.probe(ep,ep,"replica","primary")
            query.assert_not_called()
            password.chmod(0o644)
            with self.assertRaises(GateError):ep.environment()
            password.chmod(0o600);link=root/"link";link.symlink_to(password)
            with self.assertRaises(GateError):ha.Endpoint("primary",5432,str(ca),str(link)).environment()
            for hostname in ("", "host,other", "/socket","postgres://host"):
                with self.assertRaises(GateError):ha.Endpoint(hostname,5432,str(ca),str(password)).environment()
