"""Synthetic failure cases for the WORM receipt contract; real acceptance is separate."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from io import BytesIO
from time import time

from integrations.wazuh.archive_delivery import Archive, ArchiveDelivery, bucket_name, digest, object_key, utc
from integrations.wazuh.remote_ingest import Store, IntakeError, canonical


def events(count=3):
    return {"schema_version":1,"events":[
        {"service":"agentic-sec-gate","event":"RESULT","id":f"{i+1:032x}","principal":"agent",
         "operation":"invoke","outcome":"DENY","time_unix_nano":"1700000000000000000"}
        for i in range(count)]}


class SyntheticArchive:
    def __init__(self, tenant="alpha", target="a"*64):
        self.tenant,self.target,self.bucket,self.days=tenant,target,bucket_name(tenant),1
        self.objects={}
        self.lost=False

    def put(self,key,raw,until):
        self.objects.setdefault(key,(raw,until,"v-"+key[-20:]))
        if self.lost:
            raise IntakeError("Lost acknowledgement")
        return self.verify(key,raw,until,self.objects[key][2])

    def verify(self,key,raw,until,version):
        actual,retention,stored=self.objects[key]
        if (actual,stored)!=(raw,version) or retention<until:
            raise IntakeError("Bad archived object")
        return {"version_id":stored,"object_sha256":digest(actual),"retain_until":retention}


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.store=Store(self.root)
        for tenant in ("alpha","beta"):
            self.store.accept(tenant,"worker",canonical(events()))

    def test_pending_survives_lost_ack_restart_and_changed_limit(self):
        archive=SyntheticArchive()
        archive.lost=True
        with self.assertRaises(IntakeError):
            ArchiveDelivery(self.root).deliver(archive,"worker",2)
        archive.lost=False
        ledger=ArchiveDelivery(self.root)
        first=ledger.deliver(archive,"worker",1)
        self.assertEqual(first["event_count"],2)
        self.assertEqual(len(archive.objects),1)
        self.assertEqual(ledger.verify(archive,"worker",first["batch_id"])["version_id"],first["version_id"])
        self.assertEqual(ledger.deliver(archive,"worker")["event_count"],1)
        self.assertEqual(ledger.deliver(archive,"worker")["status"],"UP_TO_DATE")

    def test_tamper_and_shorter_retention_preserve_pending(self):
        archive=SyntheticArchive()
        archive.lost=True
        ledger=ArchiveDelivery(self.root)
        with self.assertRaises(IntakeError): ledger.deliver(archive,"worker",2)
        archive.lost=False
        key=next(iter(archive.objects))
        original=archive.objects[key]
        for bad in ((b"bad",*original[1:]),(original[0],original[1]-1,original[2])):
            archive.objects[key]=bad
            with self.assertRaises(IntakeError): ledger.deliver(archive,"worker",1)
        archive.objects[key]=original
        result=ledger.deliver(archive,"worker",1)
        self.assertEqual(result["event_count"],2)
        archive.objects[key]=(original[0],original[1]+100,original[2])
        self.assertEqual(ledger.verify(archive,"worker",result["batch_id"])["receipt_sha256"],result["receipt_sha256"])
        archive.objects[key]=(original[0],original[1]+100,"replacement")
        with self.assertRaises(IntakeError): ledger.verify(archive,"worker",result["batch_id"])

    def test_tenant_and_target_bound(self):
        ledger=ArchiveDelivery(self.root)
        a,b,c=SyntheticArchive(),SyntheticArchive("beta"),SyntheticArchive(target="b"*64)
        one=ledger.deliver(a,"worker")
        self.assertEqual(ledger.deliver(b,"worker")["event_count"],3)
        self.assertEqual(ledger.deliver(c,"worker")["event_count"],3)
        with self.assertRaises(IntakeError): ledger.verify(b,"worker",one["batch_id"])
        a.bucket=b.bucket
        with self.assertRaises(IntakeError): ledger.deliver(a,"worker")

    def test_exact_version_get_and_compliance(self):
        c=Archive.__new__(Archive)
        c.bucket=bucket_name("alpha"); c.client=Mock()
        c.client.get_bucket_versioning.return_value={"Status":"Enabled"}
        c.client.get_object_lock_configuration.return_value={"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}}
        raw=b'{"synthetic":true}'; until=int(time())+86400
        def result(**kwargs):
            return {"VersionId":"v1","Body":BytesIO(raw),"ContentLength":len(raw),"Metadata":{"sha256":digest(raw)},**kwargs}
        c.client.get_object.return_value=result()
        c.client.get_object_retention.return_value={"Retention":{"Mode":"COMPLIANCE","RetainUntilDate":utc(until)}}
        self.assertEqual(c.verify("key",raw,until,"v1")["version_id"],"v1")
        c.client.get_object.assert_called_with(Bucket=c.bucket,Key="key",VersionId="v1")
        c.client.get_object_retention.assert_called_with(Bucket=c.bucket,Key="key",VersionId="v1")
        for mode,expiry in (("GOVERNANCE",until),("COMPLIANCE",until-1)):
            c.client.get_object.return_value=result()
            c.client.get_object_retention.return_value={"Retention":{"Mode":mode,"RetainUntilDate":utc(expiry)}}
            with self.assertRaises(IntakeError): c.verify("key",raw,until,"v1")
        c.client.get_bucket_versioning.return_value={"Status":"Suspended"}
        with self.assertRaises(IntakeError): c.verify("key",raw,until,"v1")

    def test_invalid_receipt_and_limits(self):
        c=SyntheticArchive(); ledger=ArchiveDelivery(self.root)
        c.put=Mock(return_value={"version_id":"null","object_sha256":"a"*64,"retain_until":int(time())+172800})
        with self.assertRaises(IntakeError): ledger.deliver(c,"worker")
        for limit in (0,101,True):
            with self.assertRaises(IntakeError): ledger.deliver(c,"worker",limit)
        for batch in ("../x","f"*63):
            with self.assertRaises(IntakeError): object_key("worker",batch)
