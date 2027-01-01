"""Detached recovery and monitoring tests; real TLS archive acceptance is separate."""
import tempfile
from pathlib import Path
from time import time
import unittest
from unittest.mock import Mock

from integrations.wazuh.archive_delivery import ArchiveDelivery, bucket_name, object_key, receipt_digest
from integrations.wazuh.archive_recovery import export_receipt, recover, parse_receipt
from integrations.wazuh.delivery import digest
from integrations.wazuh.remote_ingest import Store, IntakeError, canonical, decode


class SyntheticArchive:
    def __init__(self,tenant="alpha",target="a"*64):
        self.tenant,self.target,self.bucket,self.days=tenant,target,bucket_name(tenant),1
        self.objects={}
        self.fetches=0

    def put(self,key,raw,until):
        self.objects.setdefault(key,(raw,until,"version-1"))
        return self.verify(key,raw,until,"version-1")

    def fetch_version(self,key,sha,until,version):
        self.fetches+=1
        raw,retention,actual=self.objects[key]
        if digest(raw)!=sha or actual!=version or retention<until or retention<=time():
            raise IntakeError("Archive version mismatch")
        return raw,{"version_id":actual,"object_sha256":sha,"retain_until":retention}

    def verify(self,key,raw,until,version):
        observed,receipt=self.fetch_version(key,digest(raw),until,version)
        if observed!=raw: raise IntakeError("Body mismatch")
        return receipt


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.state=self.root/"state";self.state.mkdir(mode=0o700)
        self.receipts=self.root/"receipts";self.receipts.mkdir(mode=0o700)
        self.output=self.root/"recovered";self.output.mkdir(mode=0o700)
        store=Store(self.state)
        # Interleave scopes to show original sequences need not be contiguous.
        for tenant,event_id in (("alpha",1),("beta",1),("alpha",2)):
            store.accept(tenant,"worker",canonical({"schema_version":1,"events":[{
                "service":"agentic-sec-gate","event":"RESULT","id":f"{event_id:032x}",
                "principal":"test","operation":"invoke","outcome":"DENY","time_unix_nano":"1700000000000000000"}]}))
        self.expected=b"".join(canonical(row)+b"\n" for row in store.export("alpha"))
        self.archive=SyntheticArchive()
        self.ledger=ArchiveDelivery(self.state)
        self.delivered=self.ledger.deliver(self.archive,"worker")
        self.report=export_receipt(self.ledger,self.archive,"worker",self.delivered["batch_id"],self.receipts)
        self.receipt=self.receipts/self.report["filename"]
        self.pin=self.report["receipt_file_sha256"]
        self.key=object_key("worker",self.delivered["batch_id"])

    def test_recover_without_intake_and_repeat_no_overwrite(self):
        self.state.rename(self.root/"unavailable")
        self.assertFalse(self.state.exists())
        result=recover(self.archive,"worker",self.receipt,self.pin,self.output)
        path=self.output/result["filename"]
        self.assertEqual(path.read_bytes(),self.expected)
        self.assertEqual(result["sha256"],digest(self.expected))
        self.assertEqual(path.stat().st_mode&0o077,0)
        self.assertEqual(recover(self.archive,"worker",self.receipt,self.pin,self.output)["filename"],path.name)
        path.write_bytes(b"unexpected")
        with self.assertRaises(IntakeError): recover(self.archive,"worker",self.receipt,self.pin,self.output)
        self.assertEqual(path.read_bytes(),b"unexpected")

    def test_extension_does_not_change_detached_receipt(self):
        raw,until,version=self.archive.objects[self.key]
        self.archive.objects[self.key]=(raw,until+300,version)
        report=export_receipt(self.ledger,self.archive,"worker",self.delivered["batch_id"],self.receipts)
        self.assertEqual(report,self.report)
        self.assertEqual(recover(self.archive,"worker",self.receipt,self.pin)["retain_until"],until+300)

    def test_bad_pin_scope_and_envelope_rejected_before_network(self):
        before=self.archive.fetches
        for client,exporter,pin in ((self.archive,"worker","b"*64),(self.archive,"other",self.pin),
                                    (SyntheticArchive("beta"),"worker",self.pin),
                                    (SyntheticArchive(target="b"*64),"worker",self.pin)):
            with self.assertRaises(IntakeError): recover(client,exporter,self.receipt,pin,self.output)
            self.assertEqual(client.fetches, before if client is self.archive else 0)
        raw=self.receipt.read_bytes()
        for bad in (raw+b" ",raw.replace(b'"schema_version":1',b'"schema_version":true',1),
                    raw.replace(b'"requested_until":',b'"unexpected":',1)):
            with self.assertRaises(IntakeError): parse_receipt(bad,digest(bad),self.archive,"worker")
        self.assertEqual(list(self.output.iterdir()),[])

    def test_reduced_retention_or_wrong_version_or_tamper_never_publish(self):
        raw,until,version=self.archive.objects[self.key]
        for bad in ((raw,until-1,version),(raw,until,"other"),(b"bad",until,version)):
            self.archive.objects[self.key]=bad
            with self.assertRaises(IntakeError): recover(self.archive,"worker",self.receipt,self.pin,self.output)
        self.assertEqual(list(self.output.iterdir()),[])

    def test_schema_failure_even_with_matching_object_and_receipt_hashes(self):
        raw,until,version=self.archive.objects[self.key]
        payload=decode(raw)
        payload["events"][0]["tenant"]="beta"
        forged=canonical(payload)
        statement=decode(self.receipt.read_bytes())
        statement["object_sha256"]=digest(forged)
        statement["receipt_sha256"]=receipt_digest(statement["target"],statement["bucket"],statement["batch"],
                                          statement["version_id"],statement["object_sha256"],statement["requested_until"])
        self.receipt.write_bytes(canonical(statement))
        self.archive.objects[self.key]=(forged,until,version)
        with self.assertRaises(IntakeError):
            recover(self.archive,"worker",self.receipt,digest(self.receipt.read_bytes()),self.output)
        self.assertEqual(list(self.output.iterdir()),[])

    def test_monitor_is_read_only_and_threshold_is_fail_closed(self):
        self.assertEqual(recover(self.archive,"worker",self.receipt,self.pin)["status"],"WORM_PROJECTION_VERIFIED")
        with self.assertRaises(IntakeError):recover(self.archive,"worker",self.receipt,self.pin,min_remaining_seconds=86401)
        self.assertEqual(list(self.output.iterdir()),[])
