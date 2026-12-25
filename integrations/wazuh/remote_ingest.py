"""Bounded reference mTLS intake for normalized stopped Runtime Guard events.

A successful ACK proves a local SQLite commit, not Wazuh indexing or immutable
retention. The listener is loopback-only. Never expose it as a production server.
"""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import stat
import sys
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from governance import IDENT as JOURNAL_IDENTIFIER

MAX_BODY = 512 * 1024
MAX_EVENTS = 500
MAX_STORED = 20000
MAX_REPLY = 2048
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX32 = re.compile(r"[0-9a-f]{32}")
NANOS = re.compile(r"[0-9]{19}")
OPERATIONS = {"invoke", "approve", "pending", "stop"}
OUTCOMES = {"ALLOW", "DENY", "ERROR", "APPROVAL_REQUIRED", "APPROVED", "OK", "STOPPED"}
FIELDS = {"service", "id", "principal", "operation", "event", "outcome", "time_unix_nano"}


class IntakeError(ValueError):
    pass


class Conflict(IntakeError):
    pass


def require(ok, message="Invalid intake input"):
    if not ok:
        raise IntakeError(message)


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "Duplicate key")
        out[key] = value
    return out


def invalid_constant(_):
    raise IntakeError("Invalid JSON number")


def decode(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=invalid_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise IntakeError("Invalid JSON") from exc


def label(value):
    require(type(value) is str and LABEL.fullmatch(value), "Invalid identifier")
    return value


def fingerprint(cert_der):
    return hashlib.sha256(cert_der).hexdigest()


def validate_trust(value):
    require(type(value) is dict and set(value) == {"schema_version", "exporters"}
            and type(value["schema_version"]) is int and value["schema_version"] == 1
            and type(value["exporters"]) is list and 1 <= len(value["exporters"]) <= 64)
    result = {}
    for row in value["exporters"]:
        require(type(row) is dict and set(row) == {"fingerprint", "tenant", "exporter"})
        key = row["fingerprint"]
        require(type(key) is str and HEX64.fullmatch(key) and key not in result,
                "Invalid certificate pin")
        result[key] = (label(row["tenant"]), label(row["exporter"]))
    return result


def validate_batch(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BODY, "Invalid batch size")
    data = decode(raw)
    require(type(data) is dict and set(data) == {"schema_version", "events"}
            and type(data["schema_version"]) is int and data["schema_version"] == 1
            and type(data["events"]) is list and 1 <= len(data["events"]) <= MAX_EVENTS)
    seen = set()
    for row in data["events"]:
        require(type(row) is dict and set(row) == FIELDS, "Invalid event schema")
        require(all(type(value) is str for value in row.values()), "Invalid event type")
        require(row["service"] == "agentic-sec-gate" and row["event"] == "RESULT"
                and HEX32.fullmatch(row["id"]) and row["id"] not in seen
                and row["operation"] in OPERATIONS and row["outcome"] in OUTCOMES
                and NANOS.fullmatch(row["time_unix_nano"])
                and int(row["time_unix_nano"]) >= 1577836800000000000)
        # Principal is stopped-journal metadata, not a certificate-derived label.
        require(JOURNAL_IDENTIFIER.fullmatch(row["principal"]), "Invalid journal principal")
        seen.add(row["id"])
    return data["events"]


def scoped_digest(tenant, exporter, value):
    return hashlib.sha256(canonical([tenant, exporter, value])).hexdigest()


def project(row, tenant, exporter):
    # Tenant/exporter originate exclusively from operator certificate pins.
    return {"service": "agentic-sec-gate", "event": "RESULT",
            "id": scoped_digest(tenant, exporter, row["id"]),
            "principal": scoped_digest(tenant, exporter, row["principal"]),
            "tenant": tenant, "exporter": exporter,
            "operation": row["operation"], "outcome": row["outcome"],
            "time_unix_nano": row["time_unix_nano"]}


class Store:
    def __init__(self, directory):
        root = Path(directory).absolute()
        require(root.resolve() == root, "Symlink state directory")
        meta = root.stat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid()
                and not meta.st_mode & 0o077, "State directory must be private")
        self.path = root / "remote-events.db"
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
        try:
            fd = os.open(self.path, flags, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        meta = self.path.lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                and not meta.st_mode & 0o077 and meta.st_nlink == 1,
                "Unsafe state database")
        db = self.connect()
        try:
            db.execute("""CREATE TABLE IF NOT EXISTS records(
                seq INTEGER PRIMARY KEY, tenant TEXT NOT NULL, exporter TEXT NOT NULL,
                event_id TEXT NOT NULL, body BLOB NOT NULL,
                UNIQUE(tenant, exporter, event_id))""")
        finally:
            db.close()

    def connect(self):
        db = sqlite3.connect(str(self.path), timeout=3, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def accept(self, tenant, exporter, raw):
        label(tenant)
        label(exporter)
        rows = validate_batch(raw)
        db = self.connect()
        inserted = duplicates = 0
        try:
            db.execute("BEGIN IMMEDIATE")
            size = db.execute("SELECT count(*) FROM records").fetchone()[0]
            for row in rows:
                normalized = project(row, tenant, exporter)
                body = canonical(normalized)
                identifier = normalized["id"]
                old = db.execute(
                    "SELECT body FROM records WHERE tenant=? AND exporter=? AND event_id=?",
                    (tenant, exporter, identifier)).fetchone()
                if old is not None:
                    if old[0] != body:
                        raise Conflict("Event identity conflict")
                    duplicates += 1
                    continue
                require(size + inserted < MAX_STORED, "Storage budget reached")
                db.execute("INSERT INTO records(tenant,exporter,event_id,body) VALUES(?,?,?,?)",
                           (tenant, exporter, identifier, body))
                inserted += 1
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
        # The acknowledgment is issued only after the transaction committed.
        return {"status": "COMMITTED", "received": len(rows), "inserted": inserted,
                "duplicates": duplicates, "sha256": hashlib.sha256(raw).hexdigest()}

    def export(self, tenant):
        label(tenant)
        db = self.connect()
        try:
            rows = db.execute("SELECT body FROM records WHERE tenant=? ORDER BY seq LIMIT ?",
                              (tenant, MAX_STORED + 1)).fetchall()
            require(len(rows) <= MAX_STORED, "Export budget exceeded")
            return [decode(row[0]) for row in rows]
        finally:
            db.close()


class Server(http.server.HTTPServer):
    # TLS handshake runs with timeout on a loopback listener, not an exposed port.
    def handle_error(self, request, client_address):
        # Never log peer-provided HTTP or event details.
        pass

    def get_request(self):
        raw, address = super().get_request()
        raw.settimeout(5)
        try:
            return self.tls_context.wrap_socket(raw, server_side=True), address
        except (OSError, ssl.SSLError):
            raw.close()
            raise


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(self, status, result):
        raw = canonical(result)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(raw)

    def do_POST(self):
        if self.path != "/v1/events":
            self.reply(404, {"error": "not_found"})
            return
        cert = self.connection.getpeercert(binary_form=True)
        identity = self.server.trust.get(fingerprint(cert)) if cert else None
        if identity is None:
            self.reply(403, {"error": "exporter_denied"})
            return
        try:
            lengths = self.headers.get_all("Content-Length", [])
            types = self.headers.get_all("Content-Type", [])
            require(not self.headers.get_all("Transfer-Encoding") and len(lengths) == 1
                    and re.fullmatch(r"[1-9][0-9]{0,6}", lengths[0])
                    and types == ["application/json"])
            count = int(lengths[0])
            require(count <= MAX_BODY)
            raw = self.rfile.read(count)
            require(len(raw) == count)
            ack = self.server.store.accept(*identity, raw)
        except Conflict:
            self.reply(409, {"error": "event_conflict"})
        except IntakeError:
            self.reply(400, {"error": "invalid_event_or_budget"})
        except (OSError, sqlite3.Error):
            self.reply(503, {"error": "intake_unavailable"})
        else:
            self.reply(200, ack)

    def do_GET(self):
        self.reply(405, {"error": "write_only"})


def make_server(port, store, trust, *, cert, key, client_ca):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    context.load_verify_locations(cafile=client_ca)
    context.verify_mode = ssl.CERT_REQUIRED
    pins = validate_trust(trust)
    server = Server(("127.0.0.1", port), Handler)
    server.tls_context = context
    server.trust = pins
    server.store = store
    return server


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def send_rows(rows, endpoint, *, ca, cert=None, key=None):
    raw = canonical({"schema_version": 1, "events": rows})
    validate_batch(raw)
    p = urlsplit(endpoint)
    require(p.scheme == "https" and p.hostname and p.username is None and p.password is None
            and p.path in ("", "/") and not p.query and not p.fragment,
            "Endpoint must be a configured HTTPS origin")
    require(bool(cert) == bool(key), "Provide complete client certificate pair")
    context = ssl.create_default_context(cafile=ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert:
        context.load_cert_chain(cert, key)
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))
    req = Request(endpoint.rstrip("/") + "/v1/events", data=raw, method="POST",
                  headers={"Content-Type": "application/json", "Accept": "application/json"})
    with opener.open(req, timeout=8) as response:
        require(response.status == 200, "Intake did not acknowledge")
        payload = response.read(MAX_REPLY + 1)
        require(len(payload) <= MAX_REPLY)
    ack = decode(payload)
    require(type(ack) is dict and set(ack) == {"status", "received", "inserted", "duplicates", "sha256"}
            and ack["status"] == "COMMITTED"
            and all(type(ack[k]) is int and 0 <= ack[k] <= len(rows)
                    for k in ("inserted", "duplicates", "received"))
            and ack["received"] == len(rows) == ack["inserted"] + ack["duplicates"]
            and ack["sha256"] == hashlib.sha256(raw).hexdigest(), "Invalid intake acknowledgment")
    return ack


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    for key in ("state", "trust", "cert", "key", "client-ca"):
        serve.add_argument("--" + key, required=True)
    serve.add_argument("--port", type=int, default=9443)
    send = commands.add_parser("send")
    for key in ("snapshot", "endpoint", "ca", "cert", "key"):
        send.add_argument("--" + key, required=True)
    export = commands.add_parser("export")
    for key in ("state", "tenant", "output"):
        export.add_argument("--" + key, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            path = Path(args.trust)
            meta = path.lstat()
            require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                    and not meta.st_mode & 0o022 and 0 < meta.st_size <= 65536,
                    "Unsafe trusted pin inventory")
            with path.open("rb") as stream:
                raw = stream.read(65537)
            require(len(raw) <= 65536)
            with make_server(args.port, Store(args.state), decode(raw), cert=args.cert,
                             key=args.key, client_ca=args.client_ca) as server:
                print(json.dumps({"status": "READY", "port": server.server_port}), flush=True)
                server.serve_forever()
        elif args.command == "send":
            from siem_events import events
            print(json.dumps(send_rows(events(args.snapshot), args.endpoint, ca=args.ca,
                                       cert=args.cert, key=args.key)))
        else:
            data = Store(args.state).export(args.tenant)
            # Refuse overwrite and terminal symlinks. Trusted operator chooses a private directory.
            fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                for row in data:
                    stream.write(canonical(row) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
        return 0
    except Exception:
        print("Intake operation failed; reconcile committed IDs before retry.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
