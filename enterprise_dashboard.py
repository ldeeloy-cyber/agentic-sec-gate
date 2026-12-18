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


def main():
    parser = argparse.ArgumentParser(description="Enterprise Command Center reference (single node)")
    parser.add_argument("--database", required=True)
    parser.add_argument("--issuer", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    provision = commands.add_parser("provision")
    revoke = commands.add_parser("revoke")
    for cmd in (provision, revoke):
        cmd.add_argument("--tenant", required=True)
        cmd.add_argument("--subject", required=True)
    provision.add_argument("--role", required=True, choices=("viewer", "admin"))
    provision.add_argument("--sarif", required=True)
    provision.add_argument("--governance", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--endpoint", required=True)
    serve.add_argument("--audience", required=True)
    serve.add_argument("--client-id", required=True)
    serve.add_argument("--ca-file")
    serve.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        if args.command == "serve":
            introspector = Introspector(args.issuer,args.endpoint,args.audience,args.client_id,
                                       os.environ.get("AGENTIC_OIDC_CLIENT_SECRET",""),ca_file=args.ca_file)
            store = DurableReports(args.database,args.issuer,introspector)
            with ThreadingHTTPServer(("127.0.0.1",args.port),handler(store)) as server:
                server.serve_forever()
        else:
            store = DurableReports(args.database,args.issuer)
            if args.command == "provision":
                store.provision(args.tenant,args.subject,args.role,read_json(args.sarif),read_json(args.governance))
            else:
                require(store.revoke(args.tenant,args.subject),"Membership not found")
        return 0
    except (GateError, OSError, sqlite3.Error, ValueError):
        print("INCOMPLETE: enterprise dashboard configuration or storage failure", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
