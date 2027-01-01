"""Offline, tenant/exporter-scoped incremental delivery reconciliation.

A verified downstream copy proves byte-for-byte recovery, not Wazuh indexing.
The operator controls both private directories and the downstream copy source.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile

from integrations.wazuh.remote_ingest import (
    Store, IntakeError, MAX_BODY, MAX_EVENTS, MAX_STORED, HEX64, NANOS,
    OPERATIONS, OUTCOMES, canonical, decode, label, require,
)

PROJECTION_FIELDS = {"service", "event", "id", "principal", "tenant", "exporter",
                     "operation", "outcome", "time_unix_nano"}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def private_directory(path):
    root = Path(path).absolute()
    require(root.resolve() == root, "Symlink delivery directory")
    meta = root.stat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid()
            and not meta.st_mode & 0o077, "Delivery directory must be private")
    return root


def read_copy(path):
    path = Path(path).absolute()
    private_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                and not meta.st_mode & 0o077 and 0 < meta.st_size <= MAX_BODY,
                "Unsafe delivery copy")
        raw = stream.read(MAX_BODY + 1)
        require(len(raw) == meta.st_size and len(raw) <= MAX_BODY, "Invalid copy length")
    return raw


def publish(root, name, raw):
    """No replacement, no partial final file; retry after interruption is safe."""
    root = private_directory(root)
    require(type(name) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name)
            and type(raw) is bytes and 0 < len(raw) <= MAX_BODY, "Invalid delivery publication")
    path = root / name
    fd, temp = tempfile.mkstemp(prefix=".pending-", dir=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temp, path, follow_symlinks=False)
        except FileExistsError:
            # Preserve an unexpected existing file; never overwrite it.
            require(read_copy(path) == raw, "Existing delivery copy differs")
    finally:
        os.unlink(temp)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return path


def encode_rows(rows, tenant, exporter):
    require(1 <= len(rows) <= MAX_EVENTS, "Invalid delivery row count")
    previous = 0
    identifiers = set()
    lines = []
    for seq, event_id, body in rows:
        require(type(body) is bytes, "Invalid stored projection body")
        row = decode(body)
        require(type(seq) is int and seq > previous
                and type(row) is dict and set(row) == PROJECTION_FIELDS
                and all(type(v) is str for v in row.values())
                and row["tenant"] == tenant and row["exporter"] == exporter
                and row["service"] == "agentic-sec-gate" and row["event"] == "RESULT"
                and HEX64.fullmatch(row["id"]) and row["id"] == event_id
                and event_id not in identifiers and HEX64.fullmatch(row["principal"])
                and row["operation"] in OPERATIONS and row["outcome"] in OUTCOMES
                and NANOS.fullmatch(row["time_unix_nano"])
                and int(row["time_unix_nano"]) >= 1577836800000000000
                and canonical(row) == body, "Invalid stored projection")
        lines.append(body + b"\n")
        identifiers.add(event_id)
        previous = seq
    raw = b"".join(lines)
    require(len(raw) <= MAX_BODY, "Delivery batch too large")
    return raw


def manifest(tenant, exporter, rows):
    raw = encode_rows(rows, tenant, exporter)
    result = {"schema_version": 1, "tenant": tenant, "exporter": exporter,
              "first_seq": rows[0][0], "last_seq": rows[-1][0],
              "event_count": len(rows), "sha256": digest(raw)}
    result["batch_id"] = digest(canonical(result))
    return result, raw


class Delivery:
    """The durable pending ledger and intake records share one SQLite database."""
    def __init__(self, state):
        self.store = Store(state)
        db = self.store.connect()
        try:
            db.execute("""CREATE TABLE IF NOT EXISTS deliveries(
                batch_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, exporter TEXT NOT NULL,
                first_seq INTEGER NOT NULL, last_seq INTEGER NOT NULL,
                event_count INTEGER NOT NULL, sha256 TEXT NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
                CHECK(first_seq > 0 AND last_seq >= first_seq),
                CHECK(event_count > 0))""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS deliveries_pending_scope
                          ON deliveries(tenant, exporter) WHERE verified=0""")
        finally:
            db.close()

    @staticmethod
    def _fetch(db, tenant, exporter, first, last):
        return db.execute("""SELECT seq,event_id,body FROM records
            WHERE tenant=? AND exporter=? AND seq BETWEEN ? AND ? ORDER BY seq LIMIT ?""",
            (tenant, exporter, first, last, MAX_EVENTS+1)).fetchall()

    def _materialize(self, db, tenant, exporter, record):
        batch_id, first, last, count, checksum = record
        actual, raw = manifest(tenant, exporter, self._fetch(db, tenant, exporter, first, last))
        require((actual["batch_id"], actual["first_seq"], actual["last_seq"],
                 actual["event_count"], actual["sha256"]) ==
                (batch_id, first, last, count, checksum), "Delivery ledger mismatch")
        return actual, raw

    def stage(self, tenant, exporter, output, limit=MAX_EVENTS):
        label(tenant)
        label(exporter)
        private_directory(output)
        require(type(limit) is int and 1 <= limit <= MAX_EVENTS, "Invalid delivery limit")
        db = self.store.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            pending = db.execute("""SELECT batch_id,first_seq,last_seq,event_count,sha256
                FROM deliveries WHERE tenant=? AND exporter=? AND verified=0""",
                (tenant, exporter)).fetchone()
            if pending is not None:
                result, raw = self._materialize(db, tenant, exporter, pending)
            else:
                last = db.execute("""SELECT COALESCE(MAX(last_seq),0) FROM deliveries
                    WHERE tenant=? AND exporter=? AND verified=1""",
                    (tenant, exporter)).fetchone()[0]
                rows = db.execute("""SELECT seq,event_id,body FROM records
                    WHERE tenant=? AND exporter=? AND seq>? ORDER BY seq LIMIT ?""",
                    (tenant, exporter, last, limit)).fetchall()
                if not rows:
                    db.commit()
                    return {"status": "UP_TO_DATE", "tenant": tenant, "exporter": exporter}
                result, raw = manifest(tenant, exporter, rows)
                require(db.execute("SELECT count(*) FROM deliveries").fetchone()[0] < MAX_STORED,
                        "Delivery ledger budget reached")
                db.execute("""INSERT INTO deliveries
                    (batch_id,tenant,exporter,first_seq,last_seq,event_count,sha256)
                    VALUES(?,?,?,?,?,?,?)""",
                    tuple(result[k] for k in ("batch_id", "tenant", "exporter", "first_seq",
                                             "last_seq", "event_count", "sha256")))
            # Persist pending metadata before file publication; crash leaves a replayable batch.
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
        name = result["batch_id"] + ".jsonl"
        publish(output, name, raw)
        return {"status": "STAGED", **result, "filename": name}

    def reconcile(self, tenant, exporter, batch_id, downstream_copy):
        """Confirm exact content of an operator-supplied downstream copy only."""
        label(tenant)
        label(exporter)
        require(type(batch_id) is str and HEX64.fullmatch(batch_id), "Invalid batch ID")
        observed = read_copy(downstream_copy)
        db = self.store.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            record = db.execute("""SELECT batch_id,first_seq,last_seq,event_count,sha256,verified
                FROM deliveries WHERE tenant=? AND exporter=? AND batch_id=?""",
                (tenant, exporter, batch_id)).fetchone()
            require(record is not None, "Unknown delivery batch for scope")
            result, expected = self._materialize(db, tenant, exporter, record[:5])
            require(observed == expected, "Downstream copy mismatch")
            if not record[5]:
                db.execute("""UPDATE deliveries SET verified=1
                    WHERE tenant=? AND exporter=? AND batch_id=? AND verified=0""",
                    (tenant, exporter, batch_id))
            db.commit()
            return {"status": "COPY_VERIFIED", **result, "already_verified": bool(record[5])}
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    stage = commands.add_parser("stage")
    reconcile = commands.add_parser("reconcile")
    for command in (stage, reconcile):
        for key in ("state", "tenant", "exporter"):
            command.add_argument("--"+key, required=True)
    stage.add_argument("--output", required=True)
    stage.add_argument("--limit", type=int, default=MAX_EVENTS)
    reconcile.add_argument("--batch-id", required=True)
    reconcile.add_argument("--downstream-copy", required=True)
    args = parser.parse_args(argv)
    try:
        delivery = Delivery(args.state)
        result = (delivery.stage(args.tenant, args.exporter, args.output, args.limit)
                  if args.command == "stage" else
                  delivery.reconcile(args.tenant, args.exporter, args.batch_id, args.downstream_copy))
        print(json.dumps(result, sort_keys=True))
        return 0
    except (IntakeError, OSError, sqlite3.Error):
        print("Delivery operation failed; pending batches are not advanced on mismatch.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
