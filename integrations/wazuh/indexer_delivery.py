"""Reference HTTPS indexer delivery: create-only, exact read-back, durable scoped cursor.

The independently configured target must enforce per-tenant index privileges.
Read-back is not a signed receipt, immutable retention, or alert-search acceptance.
"""
import argparse
import base64
import json
import re
import sqlite3
import ssl
import sys
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from integrations.wazuh.delivery import digest, manifest, read_copy
from integrations.wazuh.remote_ingest import (
    Store, IntakeError, NoRedirect, MAX_EVENTS, MAX_STORED, HEX64, canonical, decode, label, require,
)

MAX_REPLY = 65536
MAX_BATCH_SECONDS = 120
MAX_OVERRIDE_SECONDS = 1800
MAX_BATCH = 100


def index_name(tenant):
    label(tenant)
    return "agentic-events-" + digest(tenant.encode("ascii"))


def credential(path):
    raw = read_copy(path)
    require(len(raw) <= 4096, "Credential size")
    data = decode(raw)
    require(type(data) is dict and set(data) == {"username", "password"}
            and type(data["username"]) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", data["username"])
            and type(data["password"]) is str and 1 <= len(data["password"]) <= 1024
            and data["password"].isascii() and all(32 <= ord(c) <= 126 for c in data["password"]),
            "Credential format")
    return data


class Indexer:
    def __init__(self, endpoint, tenant, ca, credential_file):
        p = urlsplit(endpoint)
        require(p.scheme == "https" and p.hostname and p.port is not None
                and p.username is None and p.password is None and p.path in ("", "/")
                and not p.query and not p.fragment and endpoint.isascii()
                and all(33 <= ord(c) <= 126 for c in endpoint), "Configured HTTPS origin required")
        self.origin = endpoint.rstrip("/")
        self.tenant = label(tenant)
        self.index = index_name(tenant)
        # Read CA once; the digest identifies the trust configuration used for TLS.
        from pathlib import Path
        ca_path = Path(ca)
        require(ca_path.is_file() and not ca_path.is_symlink() and 0 < ca_path.stat().st_size <= 131072,
                "Invalid indexer CA")
        ca_bytes = ca_path.read_bytes()
        require(len(ca_bytes) <= 131072, "Invalid CA size")
        context = ssl.create_default_context(cadata=ca_bytes.decode("ascii"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.target = digest(canonical({"origin": self.origin, "ca_sha256": digest(ca_bytes),
                                        "index": self.index}))
        auth = credential(credential_file)
        token = base64.b64encode((auth["username"] + ":" + auth["password"]).encode("ascii")).decode("ascii")
        self._headers = {"Authorization": "Basic " + token, "Accept": "application/json",
                         "Content-Type": "application/json"}
        self._opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))

    def request(self, method, path, raw, deadline, expected_codes):
        remaining = deadline - monotonic()
        require(remaining > 0, "Indexer delivery deadline")
        req = Request(self.origin + path, data=raw, method=method, headers=self._headers)
        try:
            response = self._opener.open(req, timeout=min(8, remaining))
        except HTTPError as exc:
            response = exc
        with response as result:
            payload = result.read(MAX_REPLY + 1)
            require(len(payload) <= MAX_REPLY and monotonic() < deadline, "Indexer response budget")
            if result.code not in expected_codes:
                # Extract only transport permission action names; do not log
                # remote reason strings, usernames, document IDs or bodies.
                actions = sorted(set(re.findall(r"(?:indices|cluster):[A-Za-z0-9:/_.*\[\]-]{1,100}",
                                               payload.decode("utf-8",errors="replace"))))[:8]
                raise IntakeError(f"Indexer {method} response rejected: {result.code}; actions={','.join(actions)}")
            data = decode(payload)
            require(type(data) is dict, "Indexer response format")
            return result.code, data

    def deliver(self, row, deadline):
        require(row["tenant"] == self.tenant, "Indexer tenant mismatch")
        doc = row["id"]
        require(type(doc) is str and HEX64.fullmatch(doc), "Invalid indexer document ID")
        prefix = "/" + self.index
        code, result = self.request("PUT", prefix + "/_create/" + doc, canonical(row), deadline, (201, 409))
        if code == 201:
            require(result.get("_index") == self.index and result.get("_id") == doc
                    and result.get("result") == "created" and type(result.get("_version")) is int
                    and result["_version"] == 1 and type(result.get("_shards")) is dict
                    and type(result["_shards"].get("failed")) is int and result["_shards"]["failed"] == 0,
                    "Invalid create acknowledgment")
        else:
            require(type(result.get("error")) is dict
                    and result["error"].get("type") == "version_conflict_engine_exception",
                    "Unexpected indexer conflict")
        _, observed = self.request("GET", prefix + "/_doc/" + doc, None, deadline, (200,))
        require(observed.get("_index") == self.index and observed.get("_id") == doc
                and observed.get("found") is True and type(observed.get("_version")) is int
                and observed["_version"] == 1 and type(observed.get("_source")) is dict
                and canonical(observed["_source"]) == canonical(row), "Indexer read-back mismatch")
        return {"id": doc, "version": 1, "source_sha256": digest(canonical(observed["_source"]))}


class IndexDelivery:
    """Separate target-bound ledger; offline-copy acknowledgments cannot advance it."""
    def __init__(self, state):
        self.store = Store(state)
        db = self.store.connect()
        try:
            db.execute("""CREATE TABLE IF NOT EXISTS indexer_deliveries(
                target TEXT NOT NULL, tenant TEXT NOT NULL, exporter TEXT NOT NULL,
                batch_id TEXT NOT NULL, first_seq INTEGER NOT NULL, last_seq INTEGER NOT NULL,
                event_count INTEGER NOT NULL, sha256 TEXT NOT NULL, receipt_sha256 TEXT,
                PRIMARY KEY(target,tenant,exporter,batch_id),
                CHECK(first_seq > 0 AND last_seq >= first_seq), CHECK(event_count > 0))""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS indexer_pending_scope
                ON indexer_deliveries(target,tenant,exporter) WHERE receipt_sha256 IS NULL""")
        finally:
            db.close()

    def deliver(self, client, exporter, limit=MAX_BATCH, batch_seconds=MAX_BATCH_SECONDS):
        tenant, target = label(client.tenant), client.target
        label(exporter)
        require(type(target) is str and re.fullmatch(r"[0-9a-f]{64}", target)
                and client.index == index_name(tenant) and type(limit) is int
                and 1 <= limit <= MAX_BATCH <= MAX_EVENTS, "Invalid index delivery scope")
        require(type(batch_seconds) is int and MAX_BATCH_SECONDS <= batch_seconds <= MAX_OVERRIDE_SECONDS,
                "Invalid index delivery deadline")
        scope = (target, tenant, exporter)
        db = self.store.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            pending = db.execute("""SELECT batch_id,first_seq,last_seq,event_count,sha256
                FROM indexer_deliveries WHERE target=? AND tenant=? AND exporter=? AND receipt_sha256 IS NULL""",
                scope).fetchone()
            if pending:
                rows = db.execute("""SELECT seq,event_id,body FROM records
                    WHERE tenant=? AND exporter=? AND seq BETWEEN ? AND ? ORDER BY seq LIMIT ?""",
                    (tenant,exporter,pending[1],pending[2],MAX_BATCH+1)).fetchall()
            else:
                last = db.execute("""SELECT COALESCE(MAX(last_seq),0) FROM indexer_deliveries
                    WHERE target=? AND tenant=? AND exporter=? AND receipt_sha256 IS NOT NULL""",
                    scope).fetchone()[0]
                rows = db.execute("""SELECT seq,event_id,body FROM records
                    WHERE tenant=? AND exporter=? AND seq>? ORDER BY seq LIMIT ?""",
                    (tenant,exporter,last,limit)).fetchall()
                if not rows:
                    db.commit()
                    return {"status":"UP_TO_DATE","target":target,"tenant":tenant,"exporter":exporter}
            require(1 <= len(rows) <= MAX_BATCH, "Invalid indexer batch size")
            batch, _ = manifest(tenant,exporter,rows)
            record = tuple(batch[k] for k in ("batch_id","first_seq","last_seq","event_count","sha256"))
            if pending:
                require(record == pending, "Pending indexer batch mismatch")
            else:
                require(db.execute("SELECT count(*) FROM indexer_deliveries").fetchone()[0] < MAX_STORED,
                        "Indexer ledger budget")
                db.execute("""INSERT INTO indexer_deliveries
                    (target,tenant,exporter,batch_id,first_seq,last_seq,event_count,sha256)
                    VALUES(?,?,?,?,?,?,?,?)""", scope+record)
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
        # Never hold a database transaction while waiting for a remote endpoint.
        deadline = monotonic() + batch_seconds
        receipts=[]
        for _,event_id,body in rows:
            item=client.deliver(decode(body),deadline)
            require(canonical(item)==canonical({"id":event_id,"version":1,"source_sha256":digest(body)}),
                    "Invalid per-event indexer receipt")
            receipts.append(item)
        receipt=digest(canonical({"target":target,"index":client.index,"batch":batch,"documents":receipts}))
        db=self.store.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            saved=db.execute("""SELECT receipt_sha256 FROM indexer_deliveries
                WHERE target=? AND tenant=? AND exporter=? AND batch_id=? AND first_seq=?
                AND last_seq=? AND event_count=? AND sha256=?""",scope+record).fetchone()
            require(saved is not None and saved[0] in (None,receipt), "Indexer receipt ledger mismatch")
            db.execute("""UPDATE indexer_deliveries SET receipt_sha256=?
                WHERE target=? AND tenant=? AND exporter=? AND batch_id=? AND receipt_sha256 IS NULL""",
                (receipt,*scope,batch["batch_id"]))
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
        return {"status":"INDEX_READBACK_VERIFIED",**batch,"target":target,"index":client.index,
                "receipt_sha256":receipt,"already_verified":saved[0] is not None}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("state","endpoint","tenant","exporter","ca","credential-file"):
        p.add_argument("--"+key,required=True)
    p.add_argument("--limit",type=int,default=MAX_BATCH)
    p.add_argument("--batch-seconds",type=int,default=MAX_BATCH_SECONDS,
                   help="Bounded delivery deadline, 120–1800 seconds; preserves pending manifest")
    a=p.parse_args()
    try:
        client=Indexer(a.endpoint,a.tenant,a.ca,a.credential_file)
        print(json.dumps(IndexDelivery(a.state).deliver(client,a.exporter,a.limit,a.batch_seconds),sort_keys=True))
        return 0
    except (IntakeError,OSError,URLError,sqlite3.Error,ValueError):
        print("Indexer delivery failed; pending batch retained.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
