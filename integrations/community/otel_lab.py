"""Real mTLS OTLP/HTTP JSON collection from a stopped Runtime Guard journal."""
import argparse
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from runtime_service import Journal,Boundary
from audit_export import export_snapshot
from gate_core import GateError


def run(binary):
    with tempfile.TemporaryDirectory(prefix="agentic-otel-") as tmp:
        root=Path(tmp)
        def certificate(name,usage):
            cert,key=root/(name+".pem"),root/(name+".key")
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                            "-subj","/CN="+name,"-addext","subjectAltName=IP:127.0.0.1",
                            "-addext","extendedKeyUsage="+usage,"-keyout",str(key),"-out",str(cert)],
                           check=True,capture_output=True,timeout=20)
            key.chmod(0o600)
            return cert,key
        server,server_key=certificate("server","serverAuth")
        client,client_key=certificate("client","clientAuth")
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            port=s.getsockname()[1]
        out=root/"received.json"
        cfg=root/"collector.json"
        cfg.write_text(json.dumps({"receivers":{"otlp":{"protocols":{"http":{
            "endpoint":f"127.0.0.1:{port}","tls":{"cert_file":str(server),"key_file":str(server_key),
            "client_ca_file":str(client)}}}}},
            "exporters":{"file":{"path":str(out)}},"service":{"pipelines":{"logs":{"receivers":["otlp"],"exporters":["file"]}}}}))
        state=root/"state"
        state.mkdir(mode=0o700)
        j=Journal(state)
        try:
            uid=10001 if os.geteuid()!=10001 else 10002
            boundary=Boundary({"schema_version":1,"principals":[{"uid":uid,"name":"lab-agent","tenant":"alpha",
                               "role":"agent","scopes":["balance:read"]}]},j)
            assert boundary.dispatch(uid,{"op":"invoke","tool":"balance","args":{"account":"alpha"}})["status"]=="ALLOW"
            assert boundary.dispatch(uid,{"op":"invoke","tool":"balance","args":{"account":"beta"}})["status"]=="DENY"
        finally:
            j.close()
        proc=subprocess.Popen([binary,"--config",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(80):
                if proc.poll() is not None:
                    raise GateError("Collector startup failed")
                try:
                    with socket.create_connection(("127.0.0.1",port),timeout=.2):
                        break
                except OSError:
                    time.sleep(.25)
            else:
                raise GateError("Collector not ready")
            endpoint=f"https://127.0.0.1:{port}"
            path=state/"audit.jsonl"
            try:
                export_snapshot(path,endpoint,ca_file=str(server))
            except OSError:
                pass
            else:
                raise GateError("Unauthenticated collector connection accepted")
            try:
                export_snapshot(path,endpoint,cert_file=str(client),key_file=str(client_key))
            except OSError:
                pass
            else:
                raise GateError("Untrusted server certificate accepted")
            result=export_snapshot(path,endpoint,ca_file=str(server),cert_file=str(client),key_file=str(client_key))
            assert result["records"]==4
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        rows=[]
        for line in out.read_text().splitlines():
            d=json.loads(line)
            for resource in d["resourceLogs"]:
                for scope in resource["scopeLogs"]:
                    rows.extend(scope["logRecords"])
        assert len(rows)==4
        outcomes=[a["value"]["stringValue"] for row in rows for a in row["attributes"] if a["key"]=="agentic.outcome"]
        assert sorted(outcomes)==["ALLOW","DENY"]
        assert "synthetic_balance" not in out.read_text() and '"account"' not in out.read_text()
        return {"status":"PASSED","scope":"real OpenTelemetry collector, mTLS, local file sink",
                "checks":["client_auth_required","untrusted_ca_denied","four_audit_records_received","outcome_integrity","no_tool_payload"],"total":5}


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--collector",required=True)
    try:
        print(json.dumps(run(p.parse_args().collector),indent=2))
    except Exception as exc:
        print("OTLP acceptance failed: "+type(exc).__name__+((": "+str(exc)) if isinstance(exc,GateError) else ""),file=sys.stderr)
        raise SystemExit(1)
