"""Destructive-to-test-state only: run as root on a disposable Linux CI runner.

Uses distinct actual kernel UIDs, a root-owned policy, no network, no real
credentials or external systems. Never run on a shared production host.
"""
import json
import os
import pwd
import secrets
import subprocess
import sys
import time
from pathlib import Path
import tempfile

ROOT=Path(__file__).resolve().parents[1]
PYTHON=sys.executable

def main():
    if os.geteuid()!=0 or not sys.platform.startswith("linux"):
        raise SystemExit("Requires disposable Linux root CI runner")
    # Use existing unallocated high-numbered UIDs; no persistent user creation.
    uids=[]
    while len(uids)<5:
        uid=200000+secrets.randbelow(500000)
        try:
            pwd.getpwuid(uid)
        except KeyError:
            if uid not in uids:
                uids.append(uid)
    gateway,agent,reviewer,operator,other=uids
    gid=gateway
    # Hosted runners may grant the runner ownership of /opt. Use a root-owned
    # system directory and validate all ancestors without weakening policy checks.
    parent = Path("/var/lib")
    for ancestor in (parent, *parent.parents):
        meta = ancestor.stat()
        if ancestor.resolve() != ancestor or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise RuntimeError("Integration test requires root-controlled directory: " + str(ancestor))
    with tempfile.TemporaryDirectory(prefix="agentic-ci-",dir=parent) as tmp:
        root=Path(tmp)
        root.chmod(0o755)
        policy=root/"policy.json"
        policy.write_text(json.dumps({"schema_version":1,"principals":[
            {"uid":agent,"name":"a","tenant":"alpha","role":"agent","scopes":["balance:read","payment:simulate","rag:read"]},
            {"uid":reviewer,"name":"r","tenant":"alpha","role":"approver","scopes":[]},
            {"uid":operator,"name":"o","tenant":"installation","role":"operator","scopes":[]},
            {"uid":other,"name":"b","tenant":"beta","role":"agent","scopes":["rag:read"]}]}))
        policy.chmod(0o644)
        run=root/"run"
        state=root/"state"
        for path,mode in ((run,0o750),(state,0o700)):
            path.mkdir()
            os.chown(path,gateway,gid)
            path.chmod(mode)
        sock=run/"gate.sock"
        # Copy only the required trusted modules to a root-owned, read-only path.
        for name in ("runtime_service.py","runtime_client.py","runtime_guard.py","gate_core.py","governance.py","llm_controls.py"):
            target=root/name
            target.write_bytes((ROOT/name).read_bytes())
            target.chmod(0o644)

        def spawn():
            return subprocess.Popen([PYTHON,str(root/"runtime_service.py"),"--policy",str(policy),
                "--socket",str(sock),"--state",str(state)],cwd=root,user=gateway,group=gid,extra_groups=[],
                stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,env={"PATH":"/usr/bin:/bin","PYTHONNOUSERSITE":"1"})

        def wait_ready(proc):
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("Gateway startup failed: "+proc.stderr.read().decode()[:500])
                if sock.exists() and sock.stat().st_mode & 0o777==0o660:
                    return
                time.sleep(.05)
            raise RuntimeError("Gateway startup timeout")

        def stop(proc):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            proc.stderr.close()
            sock.unlink(missing_ok=True)  # trusted test supervisor only

        def request(uid,payload):
            p=subprocess.run([PYTHON,str(root/"runtime_client.py"),"--socket",str(sock),"--server-uid",str(gateway)],
                input=json.dumps(payload),text=True,capture_output=True,cwd=root,user=uid,group=gid,
                extra_groups=[],timeout=8,env={"PATH":"/usr/bin:/bin","PYTHONNOUSERSITE":"1"})
            if p.returncode not in (0,1):
                raise RuntimeError("Unexpected client failure: "+p.stderr[:500])
            return json.loads(p.stdout)

        def check(result,expected):
            if result.get("status")!=expected:
                raise AssertionError((result,expected))

        proc=spawn()
        try:
            wait_ready(proc)
            balance={"op":"invoke","tool":"balance","args":{"account":"alpha"}}
            check(request(agent,balance),"ALLOW")
            check(request(other,balance),"DENY")
            check(request(agent,{**balance,"uid":reviewer}),"DENY")
            check(request(agent,{"op":"stop"}),"DENY")
            check(request(agent,{"op":"invoke","tool":"rag","args":{"document":"beta-public"}}),"DENY")
            payment={"op":"invoke","tool":"payment","args":{"account":"alpha","amount":25}}
            req=request(agent,payment)
            check(req,"APPROVAL_REQUIRED")
            row=request(reviewer,{"op":"pending"})["pending"][0]
            approve={"op":"approve","approval_id":req["approval_id"],"fingerprint":row["fingerprint"]}
            check(request(agent,approve),"DENY")
            check(request(reviewer,approve),"APPROVED")
            check(request(agent,{**payment,"approval_id":req["approval_id"]}),"ALLOW")
            check(request(agent,{**payment,"approval_id":req["approval_id"]}),"DENY")
            # Actual OS access controls: client cannot read journal or write policy.
            probe="import os,sys; sys.exit(1 if os.access(sys.argv[1],os.W_OK) or os.access(sys.argv[2],os.R_OK) else 0)"
            p=subprocess.run([PYTHON,"-c",probe,str(policy),str(state/"audit.jsonl")],
                             user=agent,group=gid,extra_groups=[],timeout=5)
            if p.returncode:
                raise AssertionError("Agent could access protected policy or state")
            check(request(operator,{"op":"stop"}),"STOPPED")
            check(request(agent,balance),"DENY")
        finally:
            stop(proc)
        proc=spawn()
        try:
            wait_ready(proc)
            check(request(agent,balance),"DENY")
        finally:
            stop(proc)
        print(json.dumps({"status":"PASSED","scope":"real distinct Linux UIDs, local synthetic tools",
            "checks":["allow","scope","spoofed_identity","role","tenant","approval","reviewer_only",
                      "replay","filesystem_acl","persistent_stop"]},indent=2))

if __name__=="__main__":
    main()
