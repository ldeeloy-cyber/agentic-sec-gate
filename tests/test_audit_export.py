import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
from audit_export import load_snapshot, export_snapshot
from gate_core import GateError
from runtime_service import Journal


def pair():
    common={"id":"a"*32,"principal":"agent","operation":"invoke"}
    return [{"event":"INTENT",**common},{"event":"RESULT","outcome":"DENY",**common}]


class AuditExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"audit.jsonl"
        j=Journal(Path(self.tmp.name))
        for event in pair():
            j.append(event)
        j.close()

    def test_projected_records(self):
        d,n=load_snapshot(self.path)
        self.assertEqual(n,2)
        records=d["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        self.assertEqual(records[1]["body"]["stringValue"],"agentic.audit.result")
        self.assertEqual(records[1]["attributes"][-1]["value"]["stringValue"],"DENY")

    def test_unexpected_metadata_rejected(self):
        rows=[json.loads(x) for x in self.path.read_text().splitlines()]
        rows[0]["unexpected"]="private marker"
        self.path.write_text("".join(json.dumps(x)+"\n" for x in rows))
        with self.assertRaises(GateError):
            load_snapshot(self.path)

    def test_incomplete_pair_rejected(self):
        self.path.write_text(self.path.read_text().splitlines()[0]+"\n")
        with self.assertRaises(GateError):
            load_snapshot(self.path)

    def test_mismatch_and_duplicate_pair(self):
        original=self.path.read_text()
        for text in (original+original,original.replace('"outcome":"DENY"','"outcome":"OTHER"')):
            self.path.write_text(text)
            with self.assertRaises(GateError):
                load_snapshot(self.path)

    def test_live_lock(self):
        j=Journal(Path(self.tmp.name))
        try:
            with self.assertRaises(OSError):
                load_snapshot(self.path)
        finally:
            j.close()

    def test_unsafe_permissions_and_symlink(self):
        self.path.chmod(0o666)
        with self.assertRaises(GateError):
            load_snapshot(self.path)
        self.path.chmod(0o600)
        link=self.path.parent/"link"
        link.symlink_to(self.path)
        with self.assertRaises(GateError):
            load_snapshot(link)

    def test_ack_and_partial_failure(self):
        response=MagicMock()
        response.__enter__.return_value=response
        response.status=200
        opener=MagicMock()
        opener.open.return_value=response
        with patch("audit_export.build_opener",return_value=opener):
            response.read.return_value=b'{}'
            self.assertEqual(export_snapshot(self.path,"https://collector.example.invalid")["records"],2)
            req=opener.open.call_args.args[0]
            self.assertEqual(req.full_url,"https://collector.example.invalid/v1/logs")
            response.read.return_value=b'{"partialSuccess":{"rejectedLogRecords":"1"}}'
            with self.assertRaises(GateError):
                export_snapshot(self.path,"https://collector.example.invalid")
