"""Exercise the shipped systemd units on a disposable hosted Linux VM.

Requires root; never run on a shared or production host. No real backends.
"""
import argparse
import json
import os
from pathlib import Path
import pwd
import grp
import shutil
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
INSTALL=Path("/opt/agentic-gate")
CONFIG=Path("/etc/agentic-gate")
STATE=Path("/var/lib/agentic-gate")
RUN=Path("/run/agentic-gate")
UNIT=Path("/etc/systemd/system")
NAMES=["agentic-gateway","agentic-agent","agentic-reviewer","agentic-operator","agentic-other"]
UNITS=["agentic-runtime.service","agentic-agent-example.service","agentic-sandbox-probe.service"]
MODULES=["runtime_service","runtime_client","runtime_guard","gate_core","governance","llm_controls"]
GROUP="agentic-clients"


def run(*args, expected=0):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=45)
    if p.returncode!=expected:
        raise RuntimeError(str(args[0])+" failed: "+p.stderr[-1000:])
    return p.stdout


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--disposable-host",action="store_true",required=True)
    p.parse_args()
    if os.geteuid()!=0 or Path("/proc/1/comm").read_text().strip()!="systemd":
        raise RuntimeError("Dedicated systemd Linux VM required")
    for path in (INSTALL,CONFIG,STATE,RUN,*[UNIT/n for n in UNITS]):
        if path.exists() or path.is_symlink():
            raise RuntimeError("Refusing existing deployment")
    for name in NAMES:
        try: pwd.getpwnam(name)
        except KeyError: continue
        raise RuntimeError("Existing service user")
    try: grp.getgrnam(GROUP)
    except KeyError: pass
    else: raise RuntimeError("Existing service group")
    checks=[]
    users=[]
    group=False
    def check(name,ok):
        if not ok: raise RuntimeError("Failed check: "+name)
        checks.append(name)
    try:
        run("groupadd","--system",GROUP);group=True
        for name in NAMES:
            run("useradd","--system","--gid",GROUP,"--shell","/usr/sbin/nologin","--no-create-home",name)
            users.append(name)
        gid=grp.getgrnam(GROUP).gr_gid
        uid={name:pwd.getpwnam(name).pw_uid for name in NAMES}
        check("distinct_service_uids",len(set(uid.values()))==5 and all(uid.values()))
        bindir=INSTALL/"venv/bin";bindir.mkdir(parents=True,mode=0o755)
        # Install only the trusted reference modules; no network or package download.
        for module in MODULES:
            shutil.copyfile(ROOT/(module+".py"),bindir/(module+".py"))
            (bindir/(module+".py")).chmod(0o644)
        # A root-owned wrapper makes the test independent of checkout permissions.
        for name,module in (("agentic-runtime-service","runtime_service"),("agentic-runtime-client","runtime_client")):
            dest=bindir/name
            dest.write_text("#!"+sys.executable+"\nfrom "+module+" import main\nraise SystemExit(main())\n")
            dest.chmod(0o755)
        (bindir/"python").write_text("#!/bin/sh\nexec "+sys.executable+" \"$@\"\n")
        (bindir/"python").chmod(0o755)
        # Python -c needs the installed modules on its import path.
        (bindir/"python").write_text("#!/bin/sh\nexport PYTHONPATH="+str(bindir)+"\nexec "+sys.executable+" \"$@\"\n")
        CONFIG.mkdir(mode=0o755)
        policy=json.loads((ROOT/"deployment/policy.example.json").read_text())
        for row,name in zip(policy["principals"],NAMES[1:]):
            row["uid"]=uid[name]
        path=CONFIG/"policy.json";path.write_text(json.dumps(policy))
        os.chown(path,0,gid);path.chmod(0o640)
        for name in UNITS[:2]:
            shutil.copyfile(ROOT/"deployment"/name,UNIT/name)
            (UNIT/name).chmod(0o644)
        probe=bindir/"sandbox_probe.py"
        probe.write_text("""import os,socket,sys
from pathlib import Path
from runtime_service import call
import pwd
def need(ok):
    if not ok: raise RuntimeError("sandbox invariant")
need(os.geteuid()==pwd.getpwnam("agentic-agent").pw_uid)
status=Path("/proc/self/status").read_text().splitlines()
need("NoNewPrivs:\\t1" in status)
need(any(line.startswith("CapEff:") and int(line.split()[1],16)==0 for line in status))
need(not os.access("/etc/agentic-gate/policy.json",os.R_OK))
need(not os.access("/var/lib/agentic-gate/audit.jsonl",os.R_OK))
try:
    s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
except OSError:
    pass
else:
    s.close();raise RuntimeError("network socket allowed")
need(call("/run/agentic-gate/gateway.sock",{"op":"invoke","tool":"balance","args":{"account":"alpha"}},expected_uid=pwd.getpwnam("agentic-gateway").pw_uid)["status"]=="ALLOW")
print("SANDBOX_OK")
""")
        probe.chmod(0o644)
        unit=(UNIT/UNITS[1]).read_text()
        unit="\n".join("ExecStart="+str(bindir/"python")+" "+str(probe) if line.startswith("ExecStart=") else line for line in unit.splitlines())+"\n"
        (UNIT/UNITS[2]).write_text(unit);(UNIT/UNITS[2]).chmod(0o644)
        run("systemd-analyze","verify",*[UNIT/n for n in UNITS])
        checks.append("shipped_units_verify")
        run("systemctl","daemon-reload")
        run("systemctl","start",UNITS[0])
        for _ in range(100):
            if (RUN/"gateway.sock").exists(): break
            time.sleep(.1)
        else: raise RuntimeError("Gateway not ready")
        check("gateway_active",run("systemctl","is-active",UNITS[0]).strip()=="active")
        run("systemctl","start",UNITS[1])
        check("shipped_agent_executes",run("systemctl","show",UNITS[1],"-p","Result","--value").strip()=="success")
        run("systemctl","start",UNITS[2])
        check("sandbox_uid_capabilities_network_filesystem",run("systemctl","show",UNITS[2],"-p","Result","--value").strip()=="success")
        def request(name,value):
            p=subprocess.run(["runuser","-u",name,"--",str(bindir/"agentic-runtime-client"),
                              "--socket",str(RUN/"gateway.sock"),"--server-uid",str(uid[NAMES[0]])],
                             input=json.dumps(value),text=True,capture_output=True,timeout=8)
            if p.returncode not in (0,1): raise RuntimeError("Client failed")
            return json.loads(p.stdout)["status"]
        balance={"op":"invoke","tool":"balance","args":{"account":"alpha"}}
        check("other_tenant_denied",request(NAMES[4],balance)=="DENY")
        check("agent_stop_denied",request(NAMES[1],{"op":"stop"})=="DENY")
        check("operator_stop",request(NAMES[3],{"op":"stop"})=="STOPPED")
        check("stopped_denies",request(NAMES[1],balance)=="DENY")
        run("systemctl","restart",UNITS[0])
        for _ in range(100):
            if (RUN/"gateway.sock").exists(): break
            time.sleep(.1)
        check("restart_preserves_stop",request(NAMES[1],balance)=="DENY")
        print(json.dumps({"status":"PASSED","scope":"actual shipped systemd local UID runtime units, synthetic operations on hosted VM",
                          "checks":checks,"total":len(checks)},indent=2))
    finally:
        subprocess.run(["systemctl","stop",*reversed(UNITS)],capture_output=True,timeout=30)
        for name in UNITS: (UNIT/name).unlink(missing_ok=True)
        subprocess.run(["systemctl","daemon-reload"],capture_output=True,timeout=30)
        for path in (RUN,STATE,CONFIG,INSTALL):
            if path.exists(): shutil.rmtree(path)
        for name in reversed(users): subprocess.run(["userdel",name],capture_output=True,timeout=15)
        if group: subprocess.run(["groupdel",GROUP],capture_output=True,timeout=15)


if __name__=="__main__":
    main()
