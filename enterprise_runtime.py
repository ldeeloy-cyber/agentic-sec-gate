"""Federated, single-use synthetic read gateway. Trusted deployment configuration only.

The JWT broker, policy server, and database are distinct trust dependencies.
A grant is consumed before execution; an uncertain claim is never retried.
"""
import argparse
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
from urllib.request import Request,build_opener,HTTPSHandler,ProxyHandler
from gate_core import GateError
from governance import fields,origin,require,unique_object,read_json
from llm_controls import bounded_json
from providers import NoRedirect,safe_token

HEX=re.compile(r"[0-9a-f]{64}")
MOUNTS={"spire":"spire-finance","keycloak":"keycloak-finance"}


def fingerprint(value):
    return hashlib.sha256(bounded_json(value,4096)).hexdigest()


def hexvalue(value):
    require(type(value) is str and HEX.fullmatch(value),"Invalid ledger key")
    return value


class JsonTLS:
    def __init__(self,base,ca,cert=None,key=None):
        self.base=origin(base)
        ctx=ssl.create_default_context(cafile=ca)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        require(bool(cert)==bool(key),"Incomplete TLS credential")
        if cert:
            ctx.load_cert_chain(cert,key)
        self.opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ctx))

    def post(self,path,value,headers=None):
        req=Request(self.base+path,data=bounded_json(value,32768),method="POST",
                    headers={"Content-Type":"application/json",**(headers or {})})
        with self.opener.open(req,timeout=5) as response:
            raw=response.read(65537)
        require(len(raw)<=65536,"Dependency response too large")
        return json.loads(raw,object_pairs_hook=unique_object) if raw else {}


class Broker:
    def __init__(self,transport):
        self.transport=transport

    def authenticate(self,mount,jwt):
        require(type(mount) is str and mount in MOUNTS,"Unknown issuer")
        safe_token(jwt)
        require(len(jwt)<=8192 and jwt.count(".")==2,"Invalid JWT")
        auth=self.transport.post("/v1/auth/"+mount+"/login",{"role":"runtime","jwt":jwt})["auth"]
        credential=safe_token(auth["client_token"])
        try:
            require(type(auth.get("lease_duration")) is int and 0<auth["lease_duration"]<=60 and
                    auth.get("policies")==["agentic-runtime"],"Unexpected broker grant")
            require(type(auth.get("entity_id")) is str and bool(auth["entity_id"]),"Missing broker identity")
            return MOUNTS[mount]
        finally:
            # This temporary broker credential is never passed to the caller or tool.
            self.transport.post("/v1/auth/token/revoke-self",{},{"X-Vault-Token":credential})


class PDP:
    def __init__(self,transport):
        self.transport=transport

    def allow(self,principal,proposal):
        response=self.transport.post("/v1/data/agentic/runtime/allow",
                                    {"input":{"principal":principal,"proposal":proposal}})
        return type(response) is dict and response.get("result") is True


class PostgresLedger:
    """Fixed psql statements, restricted DB role, no user-controlled SQL identifiers.

    Connection parameters are trusted operator configuration; password is read via
    libpq password file, never in command-line arguments. Only validated hex values
    enter SQL. A failed or ambiguous subprocess response is never retried.
    """
    def __init__(self,psql,env):
        self.psql=psql
        allowed={"PGHOST","PGPORT","PGDATABASE","PGUSER","PGPASSFILE","PGSSLMODE","PGSSLROOTCERT"}
        require(type(env) is dict and set(env)<=allowed and
                all(type(v) is str for v in env.values()),"Invalid DB configuration")
        require(env.get("PGSSLMODE")=="verify-full" and bool(env.get("PGSSLROOTCERT")),
                "Verified PostgreSQL TLS required")
        require(all(env.get(k) for k in ("PGHOST","PGPORT","PGDATABASE","PGUSER","PGPASSFILE")),
                "Incomplete DB configuration")
        self.env={"PATH":os.defpath,"LC_ALL":"C","PGCONNECT_TIMEOUT":"3","PGGSSENCMODE":"disable",
                  "PGOPTIONS":"-c statement_timeout=4000 -c lock_timeout=3000",**env}

    def _query(self,sql):
        p=subprocess.run([self.psql,"-X","-qAt","-w","-v","ON_ERROR_STOP=1"],input=sql,
                         text=True,capture_output=True,env=self.env,timeout=8)
        require(p.returncode==0 and p.stdout.strip() in ("t","f"),"Ledger unavailable")
        return p.stdout.strip()=="t"

    def claim(self,grant,principal,proposal,nonce,requires_review=False):
        values=[hexvalue(grant),fingerprint(principal),fingerprint(proposal),hexvalue(nonce)]
        require(type(requires_review) is bool,"Invalid review requirement")
        return self._query("SELECT agentic.claim_guarded("+",".join("'"+v+"'" for v in values)+","+str(requires_review).lower()+");")

    def approve(self,grant,principal,proposal):
        values=[hexvalue(grant),fingerprint(principal),fingerprint(proposal)]
        return self._query("SELECT agentic.approve_guarded("+",".join("'"+v+"'" for v in values)+");")

    def complete(self,grant,nonce):
        values=[hexvalue(grant),hexvalue(nonce)]
        return self._query("SELECT agentic.complete("+",".join("'"+v+"'" for v in values)+");")


def sensitive(proposal):
    return (type(proposal) is dict and set(proposal)=={"tool","args"} and
            proposal["tool"]=="payment" and type(proposal["args"]) is dict and
            set(proposal["args"])=={"account","amount"} and
            proposal["args"]["account"]=="alpha" and type(proposal["args"]["amount"]) is int and
            0<proposal["args"]["amount"]<=100)


class FederatedRuntime:
    def __init__(self,broker,pdp,ledger,peer_pins,reviewer_pin=None,reviewer_ledger=None):
        self.broker=broker
        self.pdp=pdp
        self.ledger=ledger
        require(type(peer_pins) is dict and set(peer_pins)==set(MOUNTS),"Invalid peer pin configuration")
        self.peer_pins={k:hexvalue(v) for k,v in peer_pins.items()}
        require(len(set(self.peer_pins.values()))==len(MOUNTS),"Peer certificates must be distinct")
        require((reviewer_pin is None)==(reviewer_ledger is None),"Incomplete reviewer configuration")
        self.reviewer_pin=hexvalue(reviewer_pin) if reviewer_pin is not None else None
        require(self.reviewer_pin not in self.peer_pins.values(),"Reviewer must be separate")
        self.reviewer_ledger=reviewer_ledger

    def review(self,request,peer_digest):
        try:
            if not self.reviewer_pin or type(peer_digest) is not str or not hmac.compare_digest(self.reviewer_pin,peer_digest):
                return {"status":"DENY","reason":"reviewer_identity"}
            fields(request,{"grant","principal","proposal"})
            grant=hexvalue(request["grant"])
            principal=request["principal"]; proposal=request["proposal"]
            require(type(principal) is str and principal in MOUNTS.values(),"Unknown principal")
            require(sensitive(proposal),"Invalid review operation")
            if not self.pdp.allow(principal,proposal):
                return {"status":"DENY","reason":"external_policy"}
            if not self.reviewer_ledger.approve(grant,principal,proposal):
                return {"status":"DENY","reason":"approval_unavailable"}
            return {"status":"APPROVED"}
        except Exception:
            return {"status":"ERROR","reason":"dependency_or_request_rejected"}

    def dispatch(self,request,peer_digest):
        try:
            fields(request,{"issuer","jwt","grant","proposal"})
            mount=request["issuer"]
            if type(mount) is not str or mount not in self.peer_pins or type(peer_digest) is not str or not hmac.compare_digest(self.peer_pins[mount],peer_digest):
                return {"status":"DENY","reason":"peer_identity"}
            grant=hexvalue(request["grant"])
            proposal=request["proposal"]
            fields(proposal,{"tool","args"})
            bounded_json(proposal,4096)
            # Fixed local safety floor; even an overly permissive PDP cannot expand it.
            is_sensitive=sensitive(proposal)
            if proposal!={"tool":"balance","args":{"account":"alpha"}} and not is_sensitive:
                return {"status":"DENY","reason":"local_policy"}
            principal=self.broker.authenticate(request["issuer"],request["jwt"])
            if not self.pdp.allow(principal,proposal):
                return {"status":"DENY","reason":"external_policy"}
            nonce=secrets.token_hex(32)
            if self.ledger is None:
                return {"status":"DENY","reason":"review_only_service"}
            if not self.ledger.claim(grant,principal,proposal,nonce,is_sensitive):
                return {"status":"DENY","reason":"grant_unavailable"}
            # Only a deterministic synthetic read. No real or irreversible side effects.
            result={"simulation":True,"amount":proposal["args"]["amount"]} if is_sensitive else {"synthetic_balance":1000}
            require(self.ledger.complete(grant,nonce),"Ledger completion uncertain")
            return {"status":"ALLOW","result":result}
        except Exception:
            return {"status":"ERROR","reason":"dependency_or_request_rejected"}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_POST(self):
        self.connection.settimeout(5)
        try:
            require(self.path in ("/invoke","/review") and not self.headers.get("Transfer-Encoding") and
                    self.headers.get_content_type()=="application/json","Invalid route")
            lengths=self.headers.get_all("Content-Length") or []
            require(len(lengths)==1 and re.fullmatch(r"[0-9]{1,5}",lengths[0]),"Invalid length")
            length=int(lengths[0])
            require(0<length<=16384,"Request budget")
            raw=self.rfile.read(length)
            require(len(raw)==length,"Incomplete request")
            value=json.loads(raw,object_pairs_hook=unique_object)
            peer=self.connection.getpeercert(binary_form=True)
            require(bool(peer),"Missing peer certificate")
            digest=hashlib.sha256(peer).hexdigest()
            result=self.server.runtime.review(value,digest) if self.path=="/review" else self.server.runtime.dispatch(value,digest)
        except Exception:
            result={"status":"DENY","reason":"invalid_request"}
        raw=bounded_json(result,4096)
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Server(http.server.HTTPServer):
    def __init__(self,address,runtime,ctx):
        self.runtime=runtime
        self.ctx=ctx
        super().__init__(address,Handler)

    def get_request(self):
        sock,addr=super().get_request()
        sock.settimeout(5)
        try:
            return self.ctx.wrap_socket(sock,server_side=True),addr
        except Exception:
            sock.close()
            raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True)
    a=p.parse_args()
    stage="identity"
    try:
        require(os.geteuid()!=0,"Use dedicated non-root account")
        stage="configuration"
        cfg=read_json(a.config)
        fields(cfg,{"broker","pdp","listen","cert","key","peer_ca","peer_pins"}, {"database","reviewer_pin","reviewer_database"})
        require(("reviewer_pin" in cfg)==("reviewer_database" in cfg),"Incomplete reviewer configuration")
        review=cfg.get("reviewer_database")
        require(("database" in cfg) != (review is not None),"Configure exactly one execution or reviewer database")
        b=cfg["broker"]; d=cfg["pdp"]; db=cfg.get("database")
        stage="dependencies"
        runtime=FederatedRuntime(Broker(JsonTLS(b["base"],b["ca"])),
                                 PDP(JsonTLS(d["base"],d["ca"],d["cert"],d["key"])),
                                 PostgresLedger(db["psql"],db["env"]) if db else None,cfg["peer_pins"],
                                 cfg.get("reviewer_pin"),PostgresLedger(review["psql"],review["env"]) if review else None)
        stage="tls"
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cfg["cert"],cfg["key"])
        ctx.load_verify_locations(cafile=cfg["peer_ca"])
        ctx.verify_mode=ssl.CERT_REQUIRED
        require(cfg["listen"][0]=="127.0.0.1","Reference service is loopback only")
        stage="listener"
        with Server(tuple(cfg["listen"]),runtime,ctx) as server:
            server.serve_forever(poll_interval=.2)
        return 0
    except Exception:
        print(f"Federated runtime incomplete (stage={stage}).",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
