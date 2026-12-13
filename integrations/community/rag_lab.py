"""Live disposable Qdrant TLS + read-only key + independent approved document catalog."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.request import Request,build_opener,HTTPSHandler,ProxyHandler
from urllib.error import HTTPError,URLError
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from gate_core import GateError
from llm_controls import Document
from providers import NoRedirect
from rag_guard import RagGuard,QdrantSearch
from runtime_guard import Gateway


def run(binary):
    checks=[]
    def check(name,value):
        if not value:
            raise GateError("RAG acceptance: "+name)
        checks.append(name)
    with tempfile.TemporaryDirectory(prefix="agentic-qdrant-") as tmp:
        root=Path(tmp)
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                        "-keyout",str(key),"-out",str(cert)],capture_output=True,check=True,timeout=20)
        key.chmod(0o600)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        base=f"https://127.0.0.1:{port}"
        admin,reader=secrets.token_urlsafe(40),secrets.token_urlsafe(40)
        env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"HOME":tmp,
             "QDRANT__SERVICE__HOST":"127.0.0.1","QDRANT__SERVICE__HTTP_PORT":str(port),
             "QDRANT__SERVICE__ENABLE_TLS":"true","QDRANT__SERVICE__API_KEY":admin,
             "QDRANT__SERVICE__READ_ONLY_API_KEY":reader,"QDRANT__TLS__CERT":str(cert),
             "QDRANT__TLS__KEY":str(key),"QDRANT__TELEMETRY_DISABLED":"true"}
        # Disable gRPC entirely via explicit null configuration.
        config=root/"qdrant.yaml"
        config.write_text("service:\n  grpc_port: null\ncluster:\n  enabled: false\nstorage:\n  storage_path: "+str(root/"storage")+"\n")
        ctx=ssl.create_default_context(cafile=str(cert))
        opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ctx))
        def api(path,method="GET",payload=None,credential=admin):
            headers={"Content-Type":"application/json"}
            if credential:
                headers["api-key"]=credential
            req=Request(base+path,method=method,headers=headers,data=json.dumps(payload).encode() if payload is not None else None)
            with opener.open(req,timeout=5) as response:
                raw=response.read(65537)
                if len(raw)>65536:
                    raise GateError("Qdrant response budget")
                return json.loads(raw)
        proc=subprocess.Popen([binary,"--config-path",str(config)],cwd=tmp,env=env,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise GateError("Qdrant exited")
                try:
                    api("/collections");break
                except (URLError,TimeoutError):
                    time.sleep(.25)
            else:
                raise GateError("Qdrant startup timeout")
            api("/collections/lab","PUT",{"vectors":{"size":3,"distance":"Cosine"}})
            def make(tenant,name,text):
                return Document(tenant,name,text,hashlib.sha256(text.encode()).hexdigest())
            a=make("alpha","alpha-public","Synthetic approved alpha record")
            b=make("beta","beta-public","Synthetic approved beta record")
            catalog={1:a,2:b}
            def point(i,d,vec):
                return {"id":i,"vector":vec,"payload":{"tenant":d.tenant,"document":d.name,"sha256":d.sha256}}
            points=[point(1,a,[0.8,0.6,0]),point(2,b,[1,0,0])]
            api("/collections/lab/points?wait=true","PUT",{"points":points})
            for label,credential in (("unauthenticated_denied",None),("invalid_key_denied",secrets.token_urlsafe(40))):
                try:
                    api("/collections",credential=credential)
                except HTTPError as exc:
                    check(label,exc.code in (401,403))
                else:
                    raise GateError(label)
            try:
                api("/collections/lab/points?wait=true","PUT",{"points":points},reader)
            except HTTPError as exc:
                check("read_only_write_denied",exc.code in (401,403))
            else:
                raise GateError("Read-only write accepted")
            transport=QdrantSearch(base,"lab",reader,ca_file=str(cert))
            try:
                QdrantSearch(base,"lab",reader)({"query":[1,0,0],"limit":1})
            except GateError:
                check("untrusted_ca_denied",True)
            else:
                raise GateError("Untrusted CA accepted")
            guard=RagGuard(catalog,transport)
            g=Gateway(strict_output=True,limit=30)
            ca,cb,cn=[secrets.token_urlsafe(40) for _ in range(3)]
            g.add_principal("a","alpha",ca,"agent",["rag:read"])
            g.add_principal("b","beta",cb,"agent",["rag:read"])
            g.add_principal("n","alpha",cn,"agent",[])
            g.register_tool(guard.tool());g.seal()
            args={"vector":[1,0,0],"limit":2}
            first=g.invoke(ca,"rag-search",args)
            check("tenant_alpha_filtered",first["status"]=="ALLOW" and
                  first["result"]["documents"]==[guard.store.retrieve("alpha","alpha-public")])
            second=g.invoke(cb,"rag-search",args)
            check("tenant_beta_filtered",second["status"]=="ALLOW" and
                  second["result"]["documents"]==[guard.store.retrieve("beta","beta-public")])
            check("scope_denied",g.invoke(cn,"rag-search",args)["status"]=="DENY")
            check("model_tenant_override_denied",g.invoke(ca,"rag-search",{**args,"tenant":"beta"})["status"]=="DENY")
            # Mutate only the disposable index using its trusted administrator.
            forged=point(2,a,[1,0,0])
            api("/collections/lab/points?wait=true","PUT",{"points":[forged]})
            check("forged_tenant_metadata_denied",g.invoke(ca,"rag-search",args)["status"]=="ERROR")
            api("/collections/lab/points?wait=true","PUT",{"points":points})
            altered=point(1,a,[1,0,0]);altered["payload"]["sha256"]="0"*64
            api("/collections/lab/points?wait=true","PUT",{"points":[altered]})
            check("digest_drift_denied",g.invoke(ca,"rag-search",args)["status"]=="ERROR")
            api("/collections/lab/points?wait=true","PUT",{"points":[point(3,a,[1,0,0]),*points]})
            check("unknown_index_entry_denied",g.invoke(ca,"rag-search",args)["status"]=="ERROR")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill();proc.wait(timeout=5)
    return {"status":"PASSED","scope":"real Qdrant TLS; synthetic vectors and in-process trusted gateway",
            "checks":checks,"total":len(checks)}


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--qdrant",required=True)
    try:
        print(json.dumps(run(p.parse_args().qdrant),indent=2))
    except Exception as exc:
        print("RAG acceptance failed: "+(str(exc) if isinstance(exc,GateError) else type(exc).__name__),file=sys.stderr)
        raise SystemExit(1)
