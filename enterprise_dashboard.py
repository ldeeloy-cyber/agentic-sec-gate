"""Enterprise Command Center reference: online introspection and durable local RBAC.

Only validated summaries, memberships and decision metadata are stored. Operator provisioning is offline; the
HTTP API is read-only, loopback-only and requires a trusted TLS ingress in a pilot.
SQLite is a single-node reference, not an enterprise HA database.
"""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import ssl
import stat
import sys
import tempfile
import time
from http.server import ThreadingHTTPServer
from urllib.parse import urlencode, urlsplit, quote_plus
from urllib.request import Request, build_opener, HTTPSHandler, ProxyHandler

from dashboard import handler, summarize
from gate_core import GateError
from governance import identifier, read_json, require, unique_object
from providers import NoRedirect, safe_token


def https_endpoint(value):
    require(type(value) is str and len(value) <= 2048 and value.isascii()
            and all(33 <= ord(c) <= 126 and c != "\\" for c in value),
            "Invalid identity endpoint")
    url = urlsplit(value)
    require(url.scheme == "https" and bool(url.hostname) and not url.username
            and not url.password and not url.query and not url.fragment,
            "HTTPS identity endpoint required")
    return url


def subject(value):
    require(type(value) is str and 1 <= len(value) <= 255 and value.isascii()
            and all(33 <= ord(c) <= 126 for c in value), "Invalid subject")
    return value


class Introspector:
    """RFC 7662 online introspection; no local unverified JWT claims or caching."""
    def __init__(self, issuer, endpoint, audience, client_id, secret, *, ca_file=None,
                 transport=None, clock=time.time):
        a, b = https_endpoint(issuer), https_endpoint(endpoint)
        require((a.hostname, a.port or 443) == (b.hostname, b.port or 443),
                "Introspection endpoint must use configured issuer origin")
        self.issuer, self.endpoint = issuer, endpoint
        self.audience, self.client_id = subject(audience), subject(client_id)
        require(type(secret) is str and 16 <= len(secret) <= 1024
                and secret.isascii() and all(33 <= ord(c) <= 126 for c in secret),
                "Invalid introspection client secret")
        self._secret, self._clock = secret, clock
        self._transport = transport or self._request
        if transport is None:
            tls = ssl.create_default_context(cafile=ca_file)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            self._opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=tls))

    def _request(self, token):
        basic = base64.b64encode((quote_plus(self.client_id)+":"+quote_plus(self._secret)).encode()).decode()
        req = Request(self.endpoint, method="POST",
                      data=urlencode({"token": token, "token_type_hint": "access_token"}).encode(),
                      headers={"Authorization": "Basic "+basic,
                               "Content-Type": "application/x-www-form-urlencoded",
                               "Accept": "application/json"})
        with self._opener.open(req, timeout=4) as response:
            require(response.headers.get_content_type() == "application/json", "Invalid identity response")
            raw = response.read(65537)
            require(len(raw) <= 65536, "Identity response exceeds limit")
            return json.loads(raw, object_pairs_hook=unique_object,
                              parse_constant=lambda _: (_ for _ in ()).throw(GateError("Invalid identity number")))

    def authenticate(self, token):
        try:
            safe_token(token)
            claims = self._transport(token)
            now = self._clock()
            require(type(claims) is dict and claims.get("active") is True
                    and claims.get("iss") == self.issuer, "Inactive or wrong issuer")
            aud = claims.get("aud")
            require(aud == self.audience or
                    (type(aud) is list and 0 < len(aud) <= 16 and
                     all(type(item) is str for item in aud) and self.audience in aud),
                    "Wrong audience")
            require(type(claims.get("exp")) is int and now < claims["exp"]
                    and ("nbf" not in claims or type(claims["nbf"]) is int and claims["nbf"] <= now),
                    "Expired or premature token")
            require(claims.get("token_type") == "Bearer"
                    and claims.get("typ") in ("Bearer", "at+jwt"),
                    "Not a bearer access token")
            return subject(claims.get("sub"))
        except Exception:
            # Includes HTTP/TLS failures; never log raw tokens or provider claims.
            return None


class DurableReports:
    """Local durable reports and memberships. DB and parent are trusted private files."""
    def __init__(self, path, issuer, introspector=None):
        self.path = Path(path).absolute()
        https_endpoint(issuer)
        self.issuer, self.introspector = issuer, introspector
        require(introspector is None or introspector.issuer == issuer, "Issuer mismatch")
        parent = self.path.parent.lstat()
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
                and not parent.st_mode & 0o077, "Private database directory required")
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
        info = self.path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o077 and info.st_nlink == 1, "Private database file required")
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS reports (tenant TEXT PRIMARY KEY, summary TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS memberships (
                    issuer TEXT NOT NULL, subject TEXT NOT NULL, tenant TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('viewer','admin')),
                    PRIMARY KEY(issuer,subject,tenant), FOREIGN KEY(tenant) REFERENCES reports(tenant));
                CREATE TABLE IF NOT EXISTS access_events (
                    event_id INTEGER PRIMARY KEY, occurred INTEGER NOT NULL,
                    tenant TEXT NOT NULL, actor_hash TEXT, decision TEXT NOT NULL
                    CHECK(decision IN ('ALLOW','DENY')));
            """)

    @contextmanager
    def _db(self):
        db = sqlite3.connect(str(self.path), timeout=3)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                yield db
        finally:
            db.close()

    def provision(self, tenant, actor, role, sarif, governance):
        """Trusted offline operation. Report and membership update transactionally."""
        identifier(tenant)
        subject(actor)
        require(role in ("viewer", "admin"), "Unknown dashboard role")
        summary = json.dumps(summarize(sarif, governance), separators=(",", ":"))
        with self._db() as db:
            db.execute("INSERT INTO reports VALUES (?,?) ON CONFLICT(tenant) DO UPDATE SET summary=excluded.summary",
                       (tenant, summary))
            db.execute("""INSERT INTO memberships VALUES (?,?,?,?)
                          ON CONFLICT(issuer,subject,tenant) DO UPDATE SET role=excluded.role""",
                       (self.issuer, actor, tenant, role))

    def grant_membership(self, tenant, actor, role):
        """Offline operator operation: authorize only an existing report tenant."""
        identifier(tenant)
        subject(actor)
        require(role in ("viewer", "admin"), "Unknown dashboard role")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            require(db.execute("SELECT 1 FROM reports WHERE tenant=?", (tenant,)).fetchone()
                    is not None, "Unknown report tenant")
            db.execute("INSERT INTO memberships VALUES (?,?,?,?) "
                       "ON CONFLICT(issuer,subject,tenant) DO UPDATE SET role=excluded.role",
                       (self.issuer, actor, tenant, role))

    def revoke(self, tenant, actor):
        identifier(tenant)
        subject(actor)
        with self._db() as db:
            return db.execute("DELETE FROM memberships WHERE issuer=? AND subject=? AND tenant=?",
                              (self.issuer, actor, tenant)).rowcount == 1

    def access(self, token, tenant, role="viewer"):
        try:
            identifier(tenant)
            require(role in ("viewer", "admin") and self.introspector is not None, "Invalid access request")
            actor = self.introspector.authenticate(token)
            actor_hash = hashlib.sha256((self.issuer+"\0"+actor).encode()).hexdigest() if actor else None
            with self._db() as db:
                # A write transaction serializes membership revocation and access auditing.
                db.execute("BEGIN IMMEDIATE")
                row = None if actor is None else db.execute(
                    """SELECT r.summary FROM reports r JOIN memberships m ON r.tenant=m.tenant
                       WHERE r.tenant=? AND m.issuer=? AND m.subject=?
                       AND (?='viewer' OR m.role='admin')""",
                    (tenant, self.issuer, actor, role)).fetchone()
                db.execute("INSERT INTO access_events(occurred,tenant,actor_hash,decision) VALUES (?,?,?,?)",
                           (int(time.time()), tenant, actor_hash, "ALLOW" if row else "DENY"))
                return json.loads(row[0]) if row else None
        except (GateError, sqlite3.Error, ValueError, OSError):
            return None


# Offline operator recovery: a snapshot does not carry current authorization.
# The destination is always a new private file, never an in-place overwrite.
RECOVERY_MAX_BYTES = 32 * 1024 * 1024


def _private_recovery_path(path, *, existing):
    path = Path(path).absolute()
    parent = path.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
            and not parent.st_mode & 0o077, "Private recovery directory required")
    if existing:
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o077 and info.st_nlink == 1
                and 0 < info.st_size <= RECOVERY_MAX_BYTES, "Private bounded recovery file required")
    return path


def _recovery_digest(path):
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while chunk := stream.read(65536):
            total += len(chunk)
            require(total <= RECOVERY_MAX_BYTES, "Recovery file budget")
            digest.update(chunk)
    require(total > 0, "Empty recovery file")
    return digest.hexdigest()


def _check_recovery_db(db):
    require(db.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",), "Invalid database integrity")
    require(db.execute("PRAGMA foreign_key_check").fetchone() is None, "Invalid database references")
    # Only recognize the dashboard's own versioned reference schema.
    objects = db.execute("SELECT name,type FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").fetchall()
    require(set(objects) == {(name,"table") for name in ("reports","memberships","access_events")},
            "Unexpected dashboard schema")
    for table, columns in (("reports",["tenant","summary"]),
                           ("memberships",["issuer","subject","tenant","role"]),
                           ("access_events",["event_id","occurred","tenant","actor_hash","decision"])):
        require([row[1] for row in db.execute(f"PRAGMA table_info({table})")] == columns,
                "Unexpected dashboard columns")


def recovery_copy(source, destination, *, expected_sha256=None):
    """Snapshot or restore offline. A restore revokes all snapshotted memberships.

    Source must be operator-controlled, quiesced and private. A restore requires
    the original digest from a separate trusted record, never from the model.
    No credentials, raw findings or subject identifiers are returned.
    """
    import re
    source = _private_recovery_path(source, existing=True)
    destination = _private_recovery_path(destination, existing=False)
    restoring = expected_sha256 is not None
    if restoring:
        require(type(expected_sha256) is str and re.fullmatch(r"[a-f0-9]{64}", expected_sha256)
                and _recovery_digest(source) == expected_sha256, "Recovery digest mismatch")
    # Fail if an operator provides a live or uncheckpointed DB; an online
    # backup from a live WAL would need a different explicit contract.
    require(not any(Path(str(source)+suffix).exists() for suffix in ("-wal","-shm","-journal")),
            "Quiesce and checkpoint the source database first")
    # Stage in a private sibling; the intended recovery path is not visible
    # until validation and membership removal succeed. Hard-link publication
    # is atomic and refuses overwrite even if another process created it.
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Recovery destination already exists")
    fd, name = tempfile.mkstemp(prefix=".recovery-",dir=destination.parent)
    os.close(fd)
    staged=Path(name)
    src = dst = None
    try:
        src = sqlite3.connect(source.as_uri()+"?mode=ro",uri=True,timeout=3)
        src.execute("PRAGMA trusted_schema=OFF")
        src.execute("PRAGMA query_only=ON")
        _check_recovery_db(src)
        dst = sqlite3.connect(str(staged),timeout=3)
        dst.execute("PRAGMA trusted_schema=OFF")
        page_size=src.execute("PRAGMA page_size").fetchone()[0]
        deadline=time.monotonic()+15
        def progress(_status,_remaining,_total):
            require(time.monotonic()<deadline and _total*page_size<=RECOVERY_MAX_BYTES,
                    "Recovery copy budget")
        src.backup(dst,pages=32,progress=progress,sleep=.05)
        _check_recovery_db(dst)
        if restoring:
            require(_recovery_digest(source)==expected_sha256,"Recovery source changed")
            with dst:
                dst.execute("DELETE FROM memberships")
            require(dst.execute("SELECT count(*) FROM memberships").fetchone()==(0,),"Recovery membership reset failed")
        dst.close();dst=None
        src.close();src=None
        digest=_recovery_digest(staged)
        with staged.open("rb") as stream:
            os.fsync(stream.fileno())
        os.link(staged,destination,follow_symlinks=False)
        return {"sha256":digest,"membership_reprovision_required":restoring}
    finally:
        if dst is not None: dst.close()
        if src is not None: src.close()
        staged.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Enterprise Command Center reference (single node)")
    parser.add_argument("--database", required=True)
    parser.add_argument("--issuer", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    provision = commands.add_parser("provision")
    revoke = commands.add_parser("revoke")
    grant = commands.add_parser("grant-membership")
    for cmd in (provision, grant, revoke):
        cmd.add_argument("--tenant", required=True)
        cmd.add_argument("--subject", required=True)
    for cmd in (provision, grant):
        cmd.add_argument("--role", required=True, choices=("viewer", "admin"))
    provision.add_argument("--sarif", required=True)
    provision.add_argument("--governance", required=True)
    backup = commands.add_parser("backup")
    backup.add_argument("--output",required=True)
    restore = commands.add_parser("restore")
    restore.add_argument("--snapshot",required=True)
    restore.add_argument("--sha256",required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--endpoint", required=True)
    serve.add_argument("--audience", required=True)
    serve.add_argument("--client-id", required=True)
    serve.add_argument("--ca-file")
    serve.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        if args.command == "backup":
            print(json.dumps(recovery_copy(args.database,args.output),sort_keys=True))
        elif args.command == "restore":
            print(json.dumps(recovery_copy(args.snapshot,args.database,expected_sha256=args.sha256),sort_keys=True))
        elif args.command == "serve":
            introspector = Introspector(args.issuer,args.endpoint,args.audience,args.client_id,
                                       os.environ.get("AGENTIC_OIDC_CLIENT_SECRET",""),ca_file=args.ca_file)
            store = DurableReports(args.database,args.issuer,introspector)
            with ThreadingHTTPServer(("127.0.0.1",args.port),handler(store)) as server:
                server.serve_forever()
        else:
            store = DurableReports(args.database,args.issuer)
            if args.command == "provision":
                store.provision(args.tenant,args.subject,args.role,read_json(args.sarif),read_json(args.governance))
            elif args.command == "grant-membership":
                store.grant_membership(args.tenant,args.subject,args.role)
            else:
                require(store.revoke(args.tenant,args.subject),"Membership not found")
        return 0
    except (GateError, OSError, sqlite3.Error, ValueError):
        print("INCOMPLETE: enterprise dashboard configuration or storage failure", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
