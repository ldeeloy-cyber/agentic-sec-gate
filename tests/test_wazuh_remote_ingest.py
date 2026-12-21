"""Tests of reference TLS transport and durable intake, not SIEM indexing."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from integrations.wazuh.remote_ingest import (
    Store, Conflict, IntakeError, canonical, validate_batch, validate_trust,
)
from integrations.wazuh.remote_lab import run
from siem_events import events


def data():
    return [{"service":"agentic-sec-gate", "event":"RESULT", "id":f"{i:032x}",
             "principal":"synthetic-agent", "operation":"invoke", "outcome":outcome,
             "time_unix_nano":"1797868800000000000"}
            for i, outcome in enumerate(["ALLOW", "DENY", "DENY", "ERROR"], 10)]


def batch(rows):
    return canonical({"schema_version":1,"events":rows})


class RemoteIngestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_real_tls_restart_and_tenant_isolation(self):
        # Complete stopped-journal pairs must survive normalization and real TLS.
        journal = self.root / "stopped.jsonl"
        raw = []
        principals = ["svc:finance", "p"*65, "p"*128, "synthetic-agent"]
        for row, principal in zip(data(), principals):
            intent = {"timestamp":"2026-12-21T00:00:00+00:00", "id":row["id"],
                      "principal":principal, "operation":row["operation"], "event":"INTENT"}
            raw.extend([intent,{**intent,"event":"RESULT","outcome":row["outcome"]}])
        journal.write_text("".join(json.dumps(row)+"\n" for row in raw))
        journal.chmod(0o600)
        rows = events(journal)
        self.assertEqual([row["principal"] for row in rows],principals)
        checks, a, b = run(self.root / "lab", rows)
        self.assertTrue(all(principal not in json.dumps(a+b) for principal in principals))
        self.assertGreaterEqual(len(checks), 15)
        self.assertEqual(len(a), 4)
        self.assertEqual(len(b), 2)

    def test_atomic_conflict_and_restart(self):
        store = Store(self.root)
        rows = data()
        self.assertEqual(store.accept("alpha", "agent", batch(rows))["inserted"], 4)
        extra = {**rows[1], "id":"f" * 32}
        changed = {**rows[0], "outcome":"ERROR"}
        with self.assertRaises(Conflict):
            store.accept("alpha", "agent", batch([extra, changed]))
        after = Store(self.root)
        self.assertEqual(len(after.export("alpha")), 4)
        self.assertEqual(after.accept("alpha", "agent", batch(rows))["duplicates"], 4)
        self.assertEqual(after.export("beta"), [])

    def test_invalid_batches_rejected_without_writes(self):
        store = Store(self.root)
        row = data()[0]
        for raw in [batch([]), batch([row, row]), batch([{**row, "tenant":"beta"}]),
                    batch([{**row, "outcome":"OTHER"}]), batch([{**row, "id":"../bad"}]),
                    batch([{**row, "principal":"bad/principal"}]),
                    batch([{**row, "principal":"p"*129}]), batch([{**row, "principal":":bad"}]), batch([{**row, "time_unix_nano":False}]),
                    b'{"schema_version":1,"schema_version":1,"events":[]}',
                    b"x" * (512 * 1024 + 1)]:
            with self.subTest(raw_length=len(raw)):
                with self.assertRaises(IntakeError):
                    store.accept("alpha", "agent", raw)
                self.assertEqual(store.export("alpha"), [])

    def test_other_exporter_and_tenant_not_correlated(self):
        store = Store(self.root)
        for tenant, exporter in [("alpha","one"),("alpha","two"),("beta","one")]:
            self.assertEqual(store.accept(tenant, exporter, batch(data()))["inserted"], 4)
        a, b = store.export("alpha"), store.export("beta")
        self.assertEqual(len(a), 8)
        self.assertEqual(len({x["principal"] for x in a}), 2)
        self.assertFalse({x["principal"] for x in a} & {x["principal"] for x in b})
        self.assertNotIn("synthetic-agent", json.dumps(a+b))

    def test_storage_budget_fails_transaction(self):
        store = Store(self.root)
        with patch("integrations.wazuh.remote_ingest.MAX_STORED", 2):
            with self.assertRaises(IntakeError):
                store.accept("alpha", "agent", batch(data()))
        self.assertEqual(store.export("alpha"), [])

    def test_untrusted_state_and_pin_configuration(self):
        self.root.chmod(0o755)
        with self.assertRaises(IntakeError):
            Store(self.root)
        self.root.chmod(0o700)
        (self.root / "remote-events.db").symlink_to(self.root / "elsewhere")
        with self.assertRaises(IntakeError):
            Store(self.root)
        p = {"fingerprint":"a"*64, "tenant":"alpha", "exporter":"one"}
        with self.assertRaises(IntakeError):
            validate_trust({"schema_version":1,"exporters":[p,p]})
        for field in ("tenant","exporter"):
            for invalid in ("bad/tenant", "svc:finance", "p"*65):
                with self.subTest(field=field, invalid=invalid), self.assertRaises(IntakeError):
                    validate_trust({"schema_version":1,"exporters":[{**p,field:invalid}]})
