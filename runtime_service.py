"""Dedicated Linux local IPC runtime for allowlisted synthetic tools."""
import argparse
from contextlib import contextmanager
import errno
import fcntl
import json
import os
import secrets
import socket
import socketserver
import stat
import struct
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from gate_core import GateError
from governance import fields, read_json, require, unique_object
from llm_controls import bounded_json
from runtime_guard import Gateway, Tool

MAX_REQUEST = 16384
MAX_RESPONSE = 65536
TIMEOUT = 3
SCOPES = {"balance:read", "payment:simulate", "rag:read"}


def receive(sock, maximum):
    deadline = time.monotonic() + TIMEOUT
    def exact(size):
        data = bytearray()
        while len(data) < size:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "Frame deadline")
            sock.settimeout(remaining)
            part = sock.recv(size - len(data))
            require(bool(part), "Truncated frame")
            data.extend(part)
        return bytes(data)
    size = struct.unpack("!I", exact(4))[0]
    require(0 < size <= maximum, "Frame size")
    try:
        value = json.loads(exact(size), object_pairs_hook=unique_object,
                           parse_constant=lambda _: (_ for _ in ()).throw(GateError("Invalid number")))
        bounded_json(value, maximum)
        return value
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise GateError("Invalid frame") from exc


def send(sock, value, maximum=MAX_RESPONSE):
    raw = bounded_json(value, maximum)
    sock.settimeout(TIMEOUT)
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def peer_uid(sock):
    require(sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"), "Linux peer credentials required")
    _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return uid


def secure_dir(path, private=False):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, "Directory must be absolute and nonsymlink")
    meta = path.stat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid(), "Wrong directory owner")
    require(not meta.st_mode & (0o077 if private else 0o022), "Insecure directory permissions")
    return path


@contextmanager
def socket_lease(path):
    """Serialize cooperating listeners for this socket even with different state dirs."""
    path=Path(path)
    secure_dir(path.parent)
    lock=path.with_name(path.name+".lock")
    fd=os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        meta=os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==os.geteuid()
                and not meta.st_mode & 0o077 and meta.st_nlink==1,"Invalid socket lease")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def socket_identity(path):
    meta=Path(path).lstat()
    require(stat.S_ISSOCK(meta.st_mode) and meta.st_uid==os.geteuid()
            and meta.st_nlink==1,"Existing path is not an owned socket")
    return (meta.st_dev,meta.st_ino)


def recover_stale_socket(path):
    """Caller holds socket lease and journal lock; only ECONNREFUSED proves staleness."""
    path=Path(path)
    try:
        identity=socket_identity(path)
    except FileNotFoundError:
        return
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        try:
            probe.connect(str(path))
        except OSError as exc:
            require(exc.errno==errno.ECONNREFUSED,"Socket state uncertain; refusing cleanup")
        else:
            raise GateError("Socket listener is active")
    require(socket_identity(path)==identity,"Socket changed during recovery")
    path.unlink()


def load_policy(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, "Policy must be absolute and nonsymlink")
    meta = path.stat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022,
            "Policy must be root-owned and not group/world writable")
    for parent in path.parents:
        p = parent.stat()
        require(p.st_uid == 0 and not p.st_mode & 0o022, "Untrusted policy parent")
    return read_json(path)


def make_gateway(policy):
    fields(policy, {"schema_version", "principals"})
    require(type(policy["schema_version"]) is int and policy["schema_version"] == 1, "Invalid policy version")
    rows = policy["principals"]
    require(type(rows) is list and 1 <= len(rows) <= 16, "Invalid principal inventory")
    gateway = Gateway(strict_output=True, limit=20)
    peers = {}
    for row in rows:
        fields(row, {"uid", "name", "tenant", "role", "scopes"})
        uid = row["uid"]
        require(type(uid) is int and 0 < uid < 2**31 and uid != os.geteuid() and uid not in peers,
                "Principal must have a distinct non-root UID")
        scopes = row["scopes"]
        require(type(scopes) is list and all(type(s) is str and s in SCOPES for s in scopes)
                and len(scopes) == len(set(scopes)), "Invalid scope")
        require(row["role"] in ("agent","approver","operator") and
                (row["role"] == "agent" or not scopes), "Invalid role or scopes")
        token = secrets.token_urlsafe(40)
        gateway.add_principal(row["name"], row["tenant"], token, row["role"], scopes, ttl=86400)
        peers[uid] = (token, row["role"], row["name"])
    gateway.register_tool(Tool("balance", "balance:read", False,
        lambda a,t: a == {"account":t}, lambda a,t: {"synthetic_balance":1000},
        output_policy=lambda o,t: o == {"synthetic_balance":1000}))
    gateway.register_tool(Tool("payment", "payment:simulate", True,
        lambda a,t: set(a)=={"account","amount"} and a["account"]==t and type(a["amount"]) is int and 0<a["amount"]<=100,
        lambda a,t: {"simulation":True,"amount":a["amount"]},
        lambda a,t: f"Simulate payment of {a['amount']} units from {t}",
        lambda o,t: type(o) is dict and set(o)=={"simulation","amount"} and o["simulation"] is True and type(o["amount"]) is int))
    gateway.register_tool(Tool("rag", "rag:read", False,
        lambda a,t: a=={"document":t+"-public"},
        lambda a,t: {"document":t+"-public","content":"Synthetic public record"},
        output_policy=lambda o,t: o=={"document":t+"-public","content":"Synthetic public record"}))
    gateway.seal()
    return gateway, peers


class Journal:
    """Local durable intent/result records; not a tamper-proof external audit sink."""
    def __init__(self, directory, limit=32*1024*1024):
        self.directory = secure_dir(directory, private=True)
        self.limit = limit
        self.stop_path = self.directory / "STOPPED"
        self.fd = os.open(self.directory/"audit.jsonl", os.O_RDWR|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(self.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            meta = os.fstat(self.fd)
            require(stat.S_ISREG(meta.st_mode) and meta.st_uid==os.geteuid() and not meta.st_mode & 0o077
                    and meta.st_nlink==1 and meta.st_size<=self.limit, "Invalid audit file")
            os.fsync(self.fd)
            self.sync_dir()
            pending=None
            with os.fdopen(os.dup(self.fd),"rb") as handle:
                for line in handle:
                    require(len(line)<=2048 and line.endswith(b"\n"),"Incomplete journal")
                    row=json.loads(line,object_pairs_hook=unique_object)
                    require(type(row) is dict and type(row.get("id")) is str and bool(row["id"]),"Invalid journal row")
                    if row.get("event")=="INTENT":
                        require(pending is None,"Unresolved journal intent")
                        pending=row["id"]
                    elif row.get("event")=="RESULT":
                        require(pending is not None and pending==row["id"],"Journal mismatch")
                        pending=None
                    else:
                        raise GateError("Invalid journal event")
            require(pending is None,"Unresolved journal intent; manual reconciliation required")
        except Exception:
            os.close(self.fd)
            raise

    def sync_dir(self):
        fd=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def ensure_operation_capacity(self):
        require(os.fstat(self.fd).st_size+4096<=self.limit,"Audit capacity exhausted")

    def append(self, event):
        row = {"timestamp":datetime.now(timezone.utc).isoformat(), **event}
        raw = bounded_json(row,2047)+b"\n"
        require(os.fstat(self.fd).st_size+len(raw)<=self.limit, "Audit capacity exhausted")
        require(os.write(self.fd,raw)==len(raw), "Incomplete audit write")
        os.fsync(self.fd)

    def persist_stop(self):
        fd = os.open(self.stop_path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self.sync_dir()

    def close(self):
        os.close(self.fd)


class Boundary:
    def __init__(self, policy, journal):
        self.gateway,self.peers = make_gateway(policy)
        self.journal = journal
        self.lock = threading.Lock()
        self.admission_lock = threading.Lock()
        self.rates = {}
        self.failed = False
        self.stopped = os.path.lexists(journal.stop_path)

    def admit(self, uid):
        if uid not in self.peers:
            return False
        with self.admission_lock:
            now = time.monotonic()
            times = self.rates.setdefault(uid,deque())
            while times and times[0] <= now-60:
                times.popleft()
            if len(times)>=60:
                return False
            times.append(now)
            return True

    def dispatch(self, uid, request):
        peer = self.peers.get(uid)
        if not peer:
            return {"status":"DENY","reason":"peer_not_authorized"}
        token,role,name = peer
        with self.lock:
            if self.failed:
                return {"status":"DENY","reason":"audit_unavailable"}
            if self.stopped:
                return {"status":"DENY","reason":"service_stopped"}
            try:
                require(type(request) is dict and type(request.get("op")) is str,"Invalid operation")
                op = request["op"]
                permitted = {"agent":{"invoke"},"approver":{"pending","approve"},"operator":{"stop"}}
                require(op in permitted[role],"Operation not permitted")
                if op=="invoke":
                    fields(request,{"op","tool","args"},{"approval_id"})
                    require(type(request["tool"]) is str and len(request["tool"])<=128 and
                            type(request["args"]) is dict,"Invalid invocation")
                    require("approval_id" not in request or
                            type(request["approval_id"]) is str and len(request["approval_id"])<=128,"Invalid approval")
                elif op=="approve":
                    fields(request,{"op","approval_id","fingerprint"})
                    require(type(request["approval_id"]) is str and len(request["approval_id"])<=128 and
                            type(request["fingerprint"]) is str and len(request["fingerprint"])==64,"Invalid approval")
                elif op=="pending":
                    fields(request,{"op"},{"offset"})
                    require(type(request.get("offset",0)) is int and 0<=request.get("offset",0)<=1000,"Invalid offset")
                else:
                    fields(request,{"op"})
            except GateError:
                return {"status":"DENY","reason":"request_policy"}
            correlation=secrets.token_hex(16)
            try:
                self.journal.ensure_operation_capacity()
                self.journal.append({"event":"INTENT","id":correlation,"principal":name,"operation":op})
                if op=="invoke":
                    result=self.gateway.invoke(token,request["tool"],request["args"],request.get("approval_id"))
                elif op=="approve":
                    result=self.gateway.approve(token,request["approval_id"],request["fingerprint"])
                elif op=="pending":
                    offset=request.get("offset",0)
                    rows=self.gateway.pending(token)
                    result={"status":"OK","pending":rows[offset:offset+2],
                            "next_offset":offset+2 if len(rows)>offset+2 else None}
                else:
                    self.journal.persist_stop()
                    self.stopped=True
                    result=self.gateway.stop(token)
                self.journal.append({"event":"RESULT","id":correlation,"principal":name,"operation":op,
                                     "outcome":result["status"]})
                return result
            except Exception:
                self.failed=True
                return {"status":"ERROR","reason":"audit_or_state_unavailable"}


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            uid=peer_uid(self.request)
            if not self.server.boundary.admit(uid):
                send(self.request,{"status":"DENY","reason":"peer_or_rate_limit"})
                return
            send(self.request,self.server.boundary.dispatch(uid,receive(self.request,MAX_REQUEST)))
        except (GateError,OSError,ValueError,RecursionError):
            try:
                send(self.request,{"status":"DENY","reason":"invalid_frame"})
            except (GateError,OSError):
                pass


class Server(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    daemon_threads=False
    block_on_close=True
    request_queue_size=16
    def __init__(self,path,boundary):
        self.boundary=boundary
        self.pools={role:threading.BoundedSemaphore(n) for role,n in
                    (("agent",5),("approver",2),("operator",1),("unknown",1))}
        self.per_uid={uid:threading.BoundedSemaphore(2) for uid in boundary.peers}
        super().__init__(str(path),Handler)

    def process_request(self,request,address):
        try:
            uid=peer_uid(request)
        except (GateError,OSError):
            self.shutdown_request(request)
            return
        peer=self.boundary.peers.get(uid)
        role=peer[1] if peer else "unknown"
        pool=self.pools[role]
        per_uid=self.per_uid.get(uid)
        if not pool.acquire(blocking=False):
            self.shutdown_request(request)
            return
        if per_uid is not None and not per_uid.acquire(blocking=False):
            pool.release()
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,(address,uid,role))
        except BaseException:
            if per_uid is not None:
                per_uid.release()
            pool.release()
            raise

    def process_request_thread(self,request,address):
        _,uid,role=address
        try:
            super().process_request_thread(request,address)
        finally:
            if uid in self.per_uid:
                self.per_uid[uid].release()
            self.pools[role].release()


def call(path, request, *, expected_uid):
    require(type(expected_uid) is int and 0 <= expected_uid < 2**31, "Expected service UID required")
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
        client.settimeout(TIMEOUT)
        client.connect(str(path))
        require(peer_uid(client)==expected_uid,"Unexpected service identity")
        send(client,request,MAX_REQUEST)
        return receive(client,MAX_RESPONSE)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy",required=True)
    parser.add_argument("--socket",required=True)
    parser.add_argument("--state",required=True)
    args=parser.parse_args()
    stage = "identity"
    try:
        require(sys.platform.startswith("linux") and os.geteuid()!=0,"Run as dedicated non-root Linux service")
        stage = "socket_directory"
        path=Path(args.socket)
        secure_dir(path.parent)
        stage = "policy"
        policy=load_policy(args.policy)
        stage = "journal"
        journal=Journal(args.state)
        try:
            stage = "authorization"
            boundary=Boundary(policy,journal)
            stage = "listener"
            with socket_lease(path):
                recover_stale_socket(path)
                identity=None
                try:
                    with Server(path,boundary) as server:
                        identity=socket_identity(path)
                        os.chmod(path,0o660)
                        try:
                            server.serve_forever(poll_interval=0.2)
                        except KeyboardInterrupt:
                            pass
                finally:
                    if identity is not None:
                        require(socket_identity(path)==identity,"Socket changed during shutdown")
                        path.unlink()
        finally:
            journal.close()
        return 0
    except (GateError,OSError,ValueError,KeyError,TypeError,RecursionError):
        print(f"Runtime service refused startup or failed closed (stage={stage}).",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
