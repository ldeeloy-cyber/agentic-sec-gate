"""Live Conjur OSS metadata-only acceptance on isolated disposable Docker network."""
import argparse
import functools
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote,urlsplit
from urllib.request import Request,build_opener,HTTPSHandler,ProxyHandler
from urllib.error import HTTPError,URLError

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from gate_core import GateError
from providers import conjur_host,https_json,NoRedirect

IMAGES={
    "conjur":"cyberark/conjur@sha256:6f1af820eea9c4edd3506c7d2a61ec3097daf65196d37578b7624a9eda3f15f4",
    "postgres":"postgres@sha256:868b5ee219026c0f34c99d696d4494ccb3705cf1a18bed1e0b9de64d9c011ccd",
    "nginx":"nginx@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236"
}


def need(value,label):
    if not value:
        raise GateError("Conjur acceptance: "+label)


def docker(*args, timeout=90, check=True, **kw):
    p=subprocess.run(["docker",*map(str,args)],capture_output=True,text=True,timeout=timeout,**kw)
    if check and p.returncode:
        raise GateError("Docker operation failed: "+str(args[0]))
    return p


def run():
    checks=[]
    def record(label,condition):
        need(condition,label)
        checks.append(label)
    prefix="agentic-lab-"+secrets.token_hex(6)
    network=prefix+"-net"
    names={k:prefix+"-"+k for k in IMAGES}
    with tempfile.TemporaryDirectory(prefix="agentic-conjur-") as tmp:
        root=Path(tmp)
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                        "-keyout",str(key),"-out",str(cert)],capture_output=True,check=True,timeout=20)
        key.chmod(0o600)
        password=secrets.token_hex(24)
        for image in IMAGES.values():
            docker("pull",image,timeout=240)
        # Generate the lab-only master key using the vendor image without network.
        master=docker("run","--rm","--network","none",IMAGES["conjur"],"data-key","generate").stdout.strip()
        need(bool(re.fullmatch(r"[A-Za-z0-9+/=]{40,100}",master)),"master key format")
        # Docker reads named variables from its child environment; no plaintext
        # env-file is created and no credential value is placed in command arguments.
        pg={"POSTGRES_PASSWORD":password,"POSTGRES_HOST_AUTH_METHOD":"password"}
        cj={"DATABASE_URL":"postgres://postgres:"+password+"@database/postgres",
            "CONJUR_DATA_KEY":master,"CONJUR_TELEMETRY_ENABLED":"false"}
        # Only the TLS proxy is published, on loopback. No database/API host ports.
        conf=root/"default.conf"
        conf.write_text('server {\n listen 443 ssl;\n ssl_certificate /cert.pem;\n ssl_certificate_key /key.pem;\n'
                        ' ssl_protocols TLSv1.2 TLSv1.3;\n location / { proxy_pass http://conjur:80; '
                        'proxy_set_header Host $http_host; proxy_set_header X-Forwarded-Proto https; }\n}\n')
        try:
            docker("network","create","--internal",network)
            docker("run","-d","--name",names["postgres"],"--network",network,"--network-alias","database",
                   *[flag for name in pg for flag in ("--env",name)],IMAGES["postgres"],
                   env={**os.environ,**pg})
            for _ in range(60):
                if docker("exec",names["postgres"],"pg_isready","-U","postgres",check=False).returncode==0:
                    break
                time.sleep(.5)
            else:
                raise GateError("Postgres not ready")
            docker("run","-d","--name",names["conjur"],"--network",network,"--network-alias","conjur",
                   *[flag for name in cj for flag in ("--env",name)],IMAGES["conjur"],"server",
                   env={**os.environ,**cj})
            # A host port on an internal bridge is not portable across Docker versions.
            # Attach only the proxy to a separate ordinary bridge for loopback ingress.
            edge=prefix+"-edge"
            docker("network","create",edge)
            docker("create","--name",names["nginx"],"--network",edge,"-p","127.0.0.1::443",
                   "--mount",f"type=bind,src={cert},dst=/cert.pem,readonly",
                   "--mount",f"type=bind,src={key},dst=/key.pem,readonly",
                   "--mount",f"type=bind,src={conf},dst=/etc/nginx/conf.d/default.conf,readonly",
                   IMAGES["nginx"])
            docker("network","connect",network,names["nginx"])
            docker("start",names["nginx"])
            address=docker("port",names["nginx"],"443/tcp").stdout.strip()
            need(bool(re.fullmatch(r"127\.0\.0\.1:\d+",address)),"unexpected bind")
            base="https://"+address
            ctx=ssl.create_default_context(cafile=str(cert))
            opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ctx))

            def api(path,method="GET",payload=None,token=None,content="application/json",encoded=False):
                headers={"Content-Type":content}
                if token:
                    headers["Authorization"]='Token token="'+token+'"'
                if encoded:
                    headers["Accept-Encoding"]="base64"
                req=Request(base+path,data=payload,headers=headers,method=method)
                with opener.open(req,timeout=6) as response:
                    data=response.read(1_000_001)
                    need(len(data)<=1_000_000,"response limit")
                    return data

            # OSS routes expose /version, not /health (appliance health endpoint).
            last="unavailable"
            for _ in range(120):
                try:
                    api("/version")
                    break
                except HTTPError as exc:
                    last="HTTP "+str(exc.code)
                except (URLError,TimeoutError):
                    last="transport unavailable"
                time.sleep(.5)
            else:
                states={k:docker("inspect","--format","{{.State.Status}}",name,check=False).stdout.strip() for k,name in names.items()}
                raise GateError("Conjur not ready ("+last+"; "+json.dumps(states)+")")
            account="agentic"
            data=docker("exec",names["conjur"],"conjurctl","account","create",account).stdout
            match=re.search(r"API key for admin:\s*(\S+)",data,re.I)
            if not match:
                match=re.search(r"admin[^\n]*api key\s*:\s*(\S+)",data,re.I)
            need(match is not None,"account bootstrap response")
            admin_key=match.group(1)
            def auth(login,credential):
                return api("/authn/"+account+"/"+quote(login,safe="")+"/authenticate","POST",
                           credential.encode(),content="application/x-www-form-urlencoded",encoded=True).decode().strip()
            admin=auth("admin",admin_key)
            policy=b"""- !host observer
- !host finance
- !host other
- !permit
  role: !host observer
  privileges: [read]
  resource: !host finance
"""
            response=json.loads(api("/policies/"+account+"/policy/root","POST",policy,admin,"application/x-yaml"))
            observer_key=response["created_roles"][account+":host:observer"]["api_key"]
            observer=auth("host/observer",observer_key)
            transport=functools.partial(https_json,ca_file=str(cert))
            observed=conjur_host(base,account,"finance",observer,transport)
            record("conjur_real_metadata",observed["id"]==account+":host:finance")
            try:
                conjur_host(base,account,"other",observer,transport)
            except GateError:
                record("conjur_least_privilege",True)
            else:
                raise GateError("unapproved resource accepted")
            try:
                auth("host/observer",secrets.token_hex(32))
            except HTTPError as exc:
                record("conjur_invalid_key_denied",exc.code in (400,401,403))
            else:
                raise GateError("invalid API key accepted")
            try:
                conjur_host(base,account,"finance",observer)
            except GateError:
                record("conjur_untrusted_ca_denied",True)
            else:
                raise GateError("untrusted CA accepted")
            # Rotate only the disposable observer's API key. Existing issued access
            # tokens may remain valid to expiry; rotation is not token revocation.
            rotated=api("/authn/"+account+"/api_key?role="+quote(account+":host:observer",safe=""),
                        "PUT",b"",admin).decode().strip()
            need(rotated and rotated!=observer_key,"rotation response")
            try:
                auth("host/observer",observer_key)
            except HTTPError as exc:
                record("conjur_old_key_denied",exc.code in (400,401,403))
            else:
                raise GateError("rotated API key still authenticates")
            new_token=auth("host/observer",rotated)
            record("conjur_rotated_key_metadata",conjur_host(base,account,"finance",new_token,transport)["id"]==account+":host:finance")
        finally:
            for name in names.values():
                docker("rm","-f","-v",name,check=False)
            docker("network","rm",network,check=False)
            docker("network","rm",prefix+"-edge",check=False)
    return {"status":"PASSED","scope":"real Conjur OSS, PostgreSQL and loopback TLS proxy",
            "checks":checks,"total":len(checks)}


if __name__=="__main__":
    try:
        print(json.dumps(run(),indent=2))
    except Exception as exc:
        print("Conjur acceptance failed: "+(str(exc) if isinstance(exc,GateError) else type(exc).__name__+
              (f" HTTP {exc.code} endpoint={urlsplit(exc.url).path.split(chr(47))[1]}" if isinstance(exc,HTTPError) else "")),file=sys.stderr)
        raise SystemExit(1)
