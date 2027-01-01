"""Real Wazuh logtest rules and correlation against actual local runtime journal events.

No external network inside the manager container, no exposed ports or production data.
Reference mTLS intake runs as a separate loopback process and commits an isolated
SQLite ledger; projected tenant-scoped events feed the actual manager localfile.
No Wazuh agent enrollment, remote indexer, or immutable retention asserted.
"""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from runtime_service import Boundary,Journal
from siem_events import events
from integrations.wazuh.remote_lab import run as remote_transport

IMAGE="wazuh/wazuh-manager@sha256:23d2bcf7e4d9dad8df31d46d2e8a62e840d6d09807a0d27691efefd7d477a48f"


def need(ok,msg):
    if not ok: raise RuntimeError(msg)


def command(args,**kw):
    return subprocess.run(args,capture_output=True,text=True,timeout=kw.pop("timeout",60),**kw)


def create_events(root):
    root.chmod(0o700)
    journal=Journal(root)
    try:
        uid=800001 if os.geteuid()!=800001 else 800002
        op=uid+2
        b=Boundary({"schema_version":1,"principals":[
            {"uid":uid,"name":"synthetic-agent","tenant":"alpha","role":"agent","scopes":["balance:read","payment:simulate"]},
            {"uid":op,"name":"synthetic-operator","tenant":"installation","role":"operator","scopes":[]}]},journal)
        def invoke(tool,args):
            return b.dispatch(uid,{"op":"invoke","tool":tool,"args":args})
        need(invoke("balance",{"account":"alpha"})["status"]=="ALLOW","positive decision")
        for _ in range(5):
            need(invoke("balance",{"account":"beta"})["status"]=="DENY","denied decision")
        need(invoke("payment",{"account":"alpha","amount":25})["status"]=="APPROVAL_REQUIRED","review decision")
        need(b.dispatch(op,{"op":"stop"})["status"]=="STOPPED","operator stop")
    finally:
        journal.close()
    result=events(root/"audit.jsonl")
    need([x["outcome"] for x in result]==["ALLOW"]+["DENY"]*5+["APPROVAL_REQUIRED","STOPPED"],"journal result sequence")
    return result


def main():
    checks=[]
    def check(name,ok):
        need(ok,name);checks.append(name)
    pull=command(["docker","pull","--platform","linux/amd64",IMAGE],timeout=360)
    need(pull.returncode==0,"Wazuh image pull failed")
    name="agentic-wazuh-"+secrets.token_hex(6)
    with tempfile.TemporaryDirectory(prefix="agentic-siem-") as tmp:
        root=Path(tmp)
        rows=create_events(root)
        check("real_runtime_decisions_normalized",len(rows)==8)
        check("only_approved_event_fields",all(set(x)=={"service","id","principal","operation","event","outcome","time_unix_nano"} for x in rows))
        transport_checks, remote_alpha, remote_beta = remote_transport(root/"remote", rows)
        checks.extend(transport_checks)
        # Mount a root-owned-style read-only configuration source; Wazuh init copies it.
        inbox=root/"inbox";inbox.mkdir(mode=0o755)
        journal_file=inbox/"events.jsonl";journal_file.touch(mode=0o644)
        config=root/"config";(config/"etc/rules").mkdir(parents=True)
        (config/"etc/rules/agentic_rules.xml").write_bytes((ROOT/"integrations/wazuh/rules.xml").read_bytes())
        try:
            p=command(["docker","run","-d","--name",name,"--network","none","--memory","3g",
                       "--pids-limit","512","--cpus","2","--security-opt","no-new-privileges",
                       "-v",str(config)+":/wazuh-config-mount:ro","-v",str(inbox)+":/agentic-ingest:ro",IMAGE])
            need(p.returncode==0,"Wazuh startup failed")
            def test(lines,expect=None):
                args=["docker","exec","-i",name,"/var/ossec/bin/wazuh-logtest"]
                if expect:
                    args+=["-U",expect]
                return command(args,input="".join(json.dumps(x,separators=(",",":"))+"\n" for x in lines),timeout=25)
            for _ in range(45):
                try:
                    p=test([rows[1]],"110101:7:json")
                    if p.returncode==0: break
                except subprocess.TimeoutExpired:
                    pass
                time.sleep(2)
            else:
                raise RuntimeError("Wazuh rule service not ready")
            check("denial_alert",True)
            check("approval_required_alert",test([rows[-2]],"110104:3:json").returncode==0)
            check("operator_stop_alert",test([rows[-1]],"110103:9:json").returncode==0)
            error={**rows[1],"outcome":"ERROR"}
            check("error_fixture_alert",test([error],"110102:10:json").returncode==0)
            # Upstream v4.14.11 Python CLI uses logging.basicConfig (stderr),
            # not stdout. Parse rule phase only; decoded event id is not a rule ID.
            def ids(p):
                output=p.stdout+"\n"+p.stderr
                need("Wazuh-logtest error" not in output and "New session was created" not in output,"Incomplete logtest session")
                return re.findall(r"(?m)^\*\*Phase 3:[^\n]*\n\s+id:\s*['\"]?(\d+)['\"]?\s*$",output)
            positive=test([rows[0]])
            check("legitimate_allow_no_security_alert",positive.returncode==0 and ids(positive)==["110100"])
            foreign=test([{**rows[1],"service":"unrelated-synthetic"}])
            check("unrelated_service_no_agentic_alert",foreign.returncode==0 and not any(x in {str(i) for i in range(110100,110106)} for x in ids(foreign)))
            distinct=test([{**row,"principal":"synthetic-"+str(i)} for i,row in enumerate(rows[1:6])])
            check("different_principals_not_correlated",distinct.returncode==0 and "110105" not in ids(distinct) and ids(distinct).count("110101")==5)
            repeated=test(rows[1:6])
            matches=ids(repeated)
            if repeated.returncode!=0 or "110105" not in matches:
                print("Correlation diagnostic rule IDs: "+str(matches)+"; return="+str(repeated.returncode),file=sys.stderr)
                print((repeated.stdout+repeated.stderr)[-2500:],file=sys.stderr) # synthetic fixture only
            check("same_principal_repeated_denial_correlation",repeated.returncode==0 and "110105" in matches and matches[0]=="110101")
            # Exercise the actual local Logcollector -> analysisd -> alerts.json path.
            # Only a disposable, read-only mount of a synthetic normalized journal is exposed.
            snippet="<localfile><location>/agentic-ingest/events.jsonl</location><log_format>json</log_format><only-future-events>no</only-future-events></localfile>"
            edit=command(["docker","exec",name,"sed","-i",
                          "0,/<ossec_config>/s|<ossec_config>|<ossec_config>"+snippet+"|",
                          "/var/ossec/etc/ossec.conf"])
            need(edit.returncode==0,"Logcollector configuration edit")
            need(command(["docker","exec",name,"/var/ossec/bin/wazuh-logcollector","-t"]).returncode==0,
                 "Logcollector configuration validation")
            check("localfile_configuration_validated",True)
            restart=command(["docker","exec",name,"/var/ossec/bin/wazuh-control","restart"],timeout=90)
            need(restart.returncode==0,"Wazuh restart failed")
            with journal_file.open("a",encoding="utf-8") as f:
                for row in rows:
                    f.write(json.dumps(row,separators=(",",":"))+"\n")
                f.flush();os.fsync(f.fileno())
            by_id={row["id"]:row for row in rows}
            observed=[]
            for _ in range(60):
                result=command(["docker","exec",name,"tail","-n","500","/var/ossec/logs/alerts/alerts.json"],timeout=15)
                observed=[]
                if result.returncode==0:
                    for line in result.stdout.splitlines():
                        try: event=json.loads(line)
                        except ValueError: continue
                        data=event.get("data",{})
                        if event.get("location")=="/agentic-ingest/events.jsonl" and data.get("id") in by_id:
                            observed.append((str(event.get("rule",{}).get("id")),data["id"]))
                if any(rule=="110103" for rule,_ in observed) and any(rule=="110105" for rule,_ in observed):
                    break
                time.sleep(2)
            check("live_localfile_denial_alert",any(rule=="110101" and by_id[i]["outcome"]=="DENY" for rule,i in observed))
            check("live_localfile_stop_alert",any(rule=="110103" and by_id[i]["outcome"]=="STOPPED" for rule,i in observed))
            check("live_localfile_correlated_alert",any(rule=="110105" and by_id[i]["outcome"]=="DENY" for rule,i in observed))
            check("live_localfile_allow_no_alert",not any(by_id[i]["outcome"]=="ALLOW" for _,i in observed))

            # Deliver only the durably committed, tenant-scoped projections from
            # the authenticated remote receiver. No untrusted process writes here.
            remote_rows=remote_alpha+remote_beta
            expected_by_id={row["id"]:row for row in remote_rows}
            with journal_file.open("a",encoding="utf-8") as f:
                for row in remote_rows:
                    f.write(json.dumps(row,separators=(",",":"))+"\n")
                f.flush();os.fsync(f.fileno())
            remote_alerts=[]
            for _ in range(60):
                result=command(["docker","exec",name,"tail","-n","500","/var/ossec/logs/alerts/alerts.json"],timeout=15)
                remote_alerts=[]
                if result.returncode==0:
                    for line in result.stdout.splitlines():
                        try: event=json.loads(line)
                        except ValueError: continue
                        fields=event.get("data",{})
                        if event.get("location")=="/agentic-ingest/events.jsonl" and fields.get("id") in expected_by_id:
                            remote_alerts.append((str(event.get("rule",{}).get("id")),fields))
                def matched(rule,tenant):
                    return any(r==rule and expected_by_id[fields["id"]]["tenant"]==tenant for r,fields in remote_alerts)
                if matched("110105","alpha") and matched("110103","alpha") and matched("110101","beta"):
                    break
                time.sleep(2)
            check("remote_live_alpha_denial",matched("110101","alpha"))
            check("remote_live_alpha_stop",matched("110103","alpha"))
            check("remote_live_alpha_correlation",matched("110105","alpha"))
            check("remote_live_beta_denial",matched("110101","beta"))
            check("remote_live_beta_no_cross_tenant_correlation",not matched("110105","beta"))
            check("remote_live_tenant_metadata_preserved",bool(remote_alerts) and all(
                fields.get("tenant")==expected_by_id[fields["id"]]["tenant"] and
                fields.get("exporter")==expected_by_id[fields["id"]]["exporter"] and
                fields.get("principal")==expected_by_id[fields["id"]]["principal"]
                for _,fields in remote_alerts))
            check("remote_live_allow_no_alert",not any(expected_by_id[fields["id"]]["outcome"]=="ALLOW"
                for _,fields in remote_alerts))


            if os.environ.get("EXPORT_SYNTHETIC_ALERTS")=="1":
                from integrations.wazuh.relay import export_alerts
                export_alerts(remote_alerts,expected_by_id)
        finally:
            command(["docker","rm","-f","-v",name],timeout=45)
    print(json.dumps({"status":"PASSED","scope":"Wazuh real JSON rules and live localfile, separate loopback mTLS intake process, durable tenant-scoped event replay ledger and verified incremental file copies, no indexer",
                      "checks":checks,"total":len(checks),"image_digest":IMAGE},indent=2))


if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("Wazuh acceptance failed: "+str(exc)[:240],file=sys.stderr)
        raise SystemExit(1)
