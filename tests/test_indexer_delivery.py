"""Synthetic ledger and response contract; real target acceptance is separate."""
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from integrations.wazuh import indexer_delivery as ix
from integrations.wazuh.delivery import Delivery, read_copy, publish
from integrations.wazuh.remote_ingest import Store, IntakeError, canonical


def events(start=1,count=3):
    return [{"service":"agentic-sec-gate","event":"RESULT","id":f"{i:032x}",
             "principal":"alpha-user","operation":"invoke","outcome":"DENY",
             "time_unix_nano":"1700000000000000000"} for i in range(start,start+count)]


class SyntheticIndexer:
    def __init__(self, tenant="alpha", target="a"*64):
        self.tenant,self.target,self.index=tenant,target,ix.index_name(tenant)
        self.docs={}
        self.fail=None
        self.calls=0

    def deliver(self,row,deadline):
        self.calls+=1
        if self.fail==self.calls:
            raise IntakeError("Synthetic outage")
        self.docs.setdefault(row["id"],row)
        return {"id":row["id"],"version":1,"source_sha256":ix.digest(canonical(self.docs[row["id"]]))}


class IndexerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.store=Store(self.root)
        for tenant,count in (("alpha",3),("beta",2)):
            self.store.accept(tenant,"workload",canonical({"schema_version":1,"events":events(count=count)}))

    def test_pending_survives_partial_remote_outage_and_restart(self):
        c=SyntheticIndexer(); c.fail=2
        d=ix.IndexDelivery(self.root)
        with self.assertRaises(IntakeError): d.deliver(c,"workload",2)
        self.assertEqual(len(c.docs),1)
        c.fail=None
        result=ix.IndexDelivery(self.root).deliver(c,"workload",1)
        self.assertEqual(result["event_count"],2)
        self.assertEqual(result["status"],"INDEX_READBACK_VERIFIED")
        self.assertEqual(len(c.docs),2)
        result=d.deliver(c,"workload")
        self.assertEqual(result["event_count"],1)
        self.assertEqual(d.deliver(c,"workload")["status"],"UP_TO_DATE")
        self.assertEqual(len(c.docs),3)

    def test_pending_manifest_recovers_with_bounded_deadline(self):
        self.store.accept("alpha","workload",canonical({"schema_version":1,"events":events(4,97)}))
        now=[0.0]
        class SlowIndexer(SyntheticIndexer):
            def deliver(self,row,deadline):
                now[0]+=0.7
                if now[0]>=deadline: raise IntakeError("deadline")
                self.docs.setdefault(row["id"],row)
                now[0]+=0.7
                if now[0]>=deadline: raise IntakeError("deadline")
                return super().deliver(row,deadline)
        c=SlowIndexer()
        d=ix.IndexDelivery(self.root)
        with patch.object(ix,"monotonic",side_effect=lambda:now[0]):
            with self.assertRaises(IntakeError):
                d.deliver(c,"workload")
            self.assertLess(len(c.docs),100)
            with self.assertRaises(IntakeError):
                d.deliver(c,"workload",1)
            report=d.deliver(c,"workload",1,batch_seconds=180)
            self.assertEqual(report["event_count"],100)
            self.assertEqual(len(c.docs),100)
            self.assertEqual(d.deliver(c,"workload")["status"],"UP_TO_DATE")
            for invalid in (119,1801,True,120.5):
                with self.assertRaises(IntakeError):
                    d.deliver(c,"workload",batch_seconds=invalid)

    def test_scope_destination_and_copy_cursor_are_distinct(self):
        spool=self.root/"spool"; dest=self.root/"dest"
        spool.mkdir(mode=0o700);dest.mkdir(mode=0o700)
        copy=Delivery(self.root)
        batch=copy.stage("alpha","workload",spool)
        saved=publish(dest,batch["filename"],read_copy(spool/batch["filename"]))
        copy.reconcile("alpha","workload",batch["batch_id"],saved)
        d=ix.IndexDelivery(self.root)
        a=SyntheticIndexer()
        b=SyntheticIndexer("beta","b"*64)
        self.assertEqual(d.deliver(a,"workload")["event_count"],3)
        self.assertEqual(d.deliver(b,"workload")["event_count"],2)
        self.assertFalse(set(a.docs)&set(b.docs))
        moved=SyntheticIndexer(target="c"*64)
        self.assertEqual(d.deliver(moved,"workload")["event_count"],3)
        self.assertEqual(d.deliver(a,"unregistered")["status"],"UP_TO_DATE")

    def test_tampered_receipt_and_bad_scope_do_not_advance(self):
        c=SyntheticIndexer()
        row=self.store.export("alpha")[0]
        c.docs[row["id"]]={**row,"outcome":"ERROR"}
        d=ix.IndexDelivery(self.root)
        with self.assertRaises(IntakeError):d.deliver(c,"workload",2)
        c.docs.clear()
        self.assertEqual(d.deliver(c,"workload",1)["event_count"],2)
        c.index=ix.index_name("beta")
        with self.assertRaises(IntakeError):d.deliver(c,"workload")
        for limit in (0,101,True):
            with self.assertRaises(IntakeError):d.deliver(SyntheticIndexer(),"workload",limit)

    def test_create_only_and_exact_get_contract(self):
        c=ix.Indexer.__new__(ix.Indexer)
        c.tenant="alpha";c.index=ix.index_name("alpha")
        row=self.store.export("alpha")[0]
        create={"_index":c.index,"_id":row["id"],"_version":1,"result":"created","_shards":{"failed":0}}
        got={"_index":c.index,"_id":row["id"],"_version":1,"found":True,"_source":row}
        conflict={"error":{"type":"version_conflict_engine_exception"}}
        for ack in ((201,create),(409,conflict)):
            c.request=Mock(side_effect=[ack,(200,got)])
            self.assertEqual(c.deliver(row,123)["source_sha256"],ix.digest(canonical(row)))
            self.assertEqual(c.request.call_args_list[0].args[:2],("PUT","/"+c.index+"/_create/"+row["id"]))
            self.assertEqual(c.request.call_args_list[1].args[:2],("GET","/"+c.index+"/_doc/"+row["id"]))
        for bad in ({**got,"_source":{**row,"outcome":"ERROR"}},
                    {**got,"_index":ix.index_name("beta")},{**got,"_version":2},{**got,"found":False}):
            c.request=Mock(side_effect=[(201,create),(200,bad)])
            with self.assertRaises(IntakeError):c.deliver(row,123)
        c.request=Mock(return_value=(201,{**create,"_shards":{"failed":1}}))
        with self.assertRaises(IntakeError):c.deliver(row,123)
        c.request=Mock(return_value=(409,{"error":{"type":"other"}}))
        with self.assertRaises(IntakeError):c.deliver(row,123)
