"""Offline delivery ledger tests: these do not assert remote indexing."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from integrations.wazuh.delivery import Delivery, read_copy, publish
from integrations.wazuh.remote_ingest import Store, IntakeError, canonical


def rows(start, count):
    return [{"service": "agentic-sec-gate", "event": "RESULT", "id": f"{i:032x}",
             "principal": "svc:test", "operation": "invoke", "outcome": "DENY",
             "time_unix_nano": "1797868800000000000"} for i in range(start, start+count)]


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "state"
        self.spool = self.root / "spool"
        self.destination = self.root / "dest"
        for path in (self.state, self.spool, self.destination):
            path.mkdir(mode=0o700)
        self.store = Store(self.state)

    def accept(self, tenant, exporter, start, count):
        return self.store.accept(tenant, exporter, canonical(
            {"schema_version": 1, "events": rows(start, count)}))

    def stage(self, limit=2, tenant="alpha", exporter="one"):
        return Delivery(self.state).stage(tenant, exporter, self.spool, limit)

    def copy(self, result):
        return publish(self.destination, result["filename"],
                       read_copy(self.spool / result["filename"]))

    def confirm(self, result, path=None, tenant="alpha", exporter="one"):
        return Delivery(self.state).reconcile(tenant, exporter, result["batch_id"],
                                              path if path is not None else self.copy(result))

    def test_incremental_partition_and_replay(self):
        self.accept("alpha", "one", 10, 1)
        self.accept("alpha", "two", 10, 2)
        self.accept("beta", "one", 10, 2)
        self.accept("alpha", "one", 11, 4)
        first = self.stage()
        self.assertEqual((first["first_seq"], first["last_seq"], first["event_count"]), (1, 6, 2))
        self.assertEqual(self.stage(1), first)  # changing limits cannot skip pending events
        self.accept("alpha", "one", 15, 1)
        copy = self.copy(first)
        self.assertFalse(self.confirm(first, copy)["already_verified"])
        second = self.stage()
        self.assertGreater(second["first_seq"], first["last_seq"])
        self.assertTrue(self.confirm(first, copy)["already_verified"])
        self.assertEqual(self.stage(), second)
        self.confirm(second)
        third = self.stage()
        self.assertEqual(third["event_count"], 2)
        self.confirm(third)
        self.assertEqual(self.stage()["status"], "UP_TO_DATE")
        other = self.stage(tenant="alpha", exporter="two")
        beta = self.stage(tenant="beta")
        self.assertEqual(other["event_count"], 2)
        self.assertEqual(beta["event_count"], 2)
        self.assertNotEqual(other["batch_id"], beta["batch_id"])
        self.assertEqual(self.store.accept("alpha", "one", canonical(
            {"schema_version": 1, "events": rows(10, 6)}))["duplicates"], 6)
        self.assertEqual(self.stage()["status"], "UP_TO_DATE")

    def test_interrupted_publication_recovers_identical_pending_batch(self):
        self.accept("alpha", "one", 10, 4)
        with patch("integrations.wazuh.delivery.publish", side_effect=OSError("simulated failure")):
            with self.assertRaises(OSError):
                self.stage()
        self.assertEqual(list(self.spool.iterdir()), [])
        staged = self.stage(4)
        self.assertEqual(staged["event_count"], 2)
        self.assertEqual(self.stage(), staged)
        self.assertEqual(len(self.copy(staged).read_bytes().splitlines()), 2)

    def test_wrong_partial_or_foreign_copy_never_advances(self):
        self.accept("alpha", "one", 10, 3)
        self.accept("beta", "one", 10, 3)
        staged, foreign = self.stage(), self.stage(tenant="beta")
        raw = read_copy(self.spool / staged["filename"])
        partial = publish(self.destination, "partial.jsonl", raw.splitlines(keepends=True)[0])
        tampered = publish(self.destination, "changed.jsonl", raw.replace(b'"DENY"', b'"ERROR"', 1))
        for invalid in (partial, tampered, self.copy(foreign)):
            with self.assertRaises(IntakeError):
                self.confirm(staged, invalid)
            self.assertEqual(self.stage(), staged)
        with self.assertRaises(IntakeError):
            self.confirm(staged, self.copy(staged), tenant="beta")
        with self.assertRaises(IntakeError):
            self.confirm(staged, self.copy(staged), exporter="two")
        self.assertEqual(self.stage(), staged)
        self.confirm(staged)
        self.assertEqual(self.stage()["event_count"], 1)

    def test_existing_file_not_overwritten_and_symlink_refused(self):
        self.accept("alpha", "one", 10, 3)
        staged = self.stage()
        path = self.spool / staged["filename"]
        raw = read_copy(path)
        path.write_bytes(b"wrong")
        with self.assertRaises(IntakeError):
            self.stage()
        self.assertEqual(path.read_bytes(), b"wrong")
        path.unlink()
        foreign = publish(self.destination, "copy.jsonl", raw)
        path.symlink_to(foreign)
        with self.assertRaises(OSError):
            self.stage()
        with self.assertRaises(OSError):
            self.confirm(staged, path)
        self.assertEqual(foreign.read_bytes(), raw)
        path.unlink()
        self.assertEqual(self.stage(), staged)

    def test_private_directory_bounds_and_bad_input(self):
        self.accept("alpha", "one", 10, 3)
        self.spool.chmod(0o755)
        with self.assertRaises(IntakeError):
            self.stage()
        self.spool.chmod(0o700)
        for limit in (0, 501, True):
            with self.assertRaises(IntakeError):
                self.stage(limit)
        staged = self.stage()
        copy = self.copy(staged)
        copy.chmod(0o644)
        with self.assertRaises(IntakeError):
            self.confirm(staged, copy)
        copy.chmod(0o600)
        with self.assertRaises(IntakeError):
            self.confirm({**staged, "batch_id": "bad"}, copy)
        self.assertEqual(self.stage(), staged)

    def test_parallel_stages_and_confirmations_same_batch(self):
        self.accept("alpha", "one", 10, 4)
        with ThreadPoolExecutor(max_workers=2) as pool:
            a, b = list(pool.map(lambda _: self.stage(), range(2)))
        self.assertEqual(a, b)
        copy = self.copy(a)
        with ThreadPoolExecutor(max_workers=2) as pool:
            confirmations = list(pool.map(lambda _: self.confirm(a, copy), range(2)))
        self.assertEqual(sorted(r["already_verified"] for r in confirmations), [False, True])
        self.assertEqual(self.stage()["event_count"], 2)

    def test_reconstruct_detects_changed_source_projection(self):
        self.accept("alpha", "one", 10, 3)
        staged = self.stage()
        copy = self.copy(staged)
        db = self.store.connect()
        try:
            raw = db.execute("SELECT body FROM records WHERE seq=1").fetchone()[0]
            db.execute("UPDATE records SET body=? WHERE seq=1",
                       (raw.replace(b'"DENY"', b'"ERROR"', 1),))
        finally:
            db.close()
        with self.assertRaises(IntakeError):
            self.stage()
        with self.assertRaises(IntakeError):
            self.confirm(staged, copy)
