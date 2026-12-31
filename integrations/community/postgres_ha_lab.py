"""Disposable two-container PostgreSQL synchronous replication and fenced promotion.

No production failover automation. The lab deliberately stops the old primary
before promoting, and retains the global STOP latch, admission quota and grants.
"""
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from time import monotonic, sleep

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from enterprise_runtime import fingerprint, PostgresLedger, FederatedRuntime
from gate_core import GateError
from integrations.community.lab_credentials import memory_credentials, private_pgpass
from integrations.community.postgres_ha_probe import Endpoint, probe

IMAGE="postgres@sha256:868b5ee219026c0f34c99d696d4494ccb3705cf1a18bed1e0b9de64d9c011ccd"
DATA="/var/lib/postgresql/data"
PROPOSAL={"tool":"balance","args":{"account":"alpha"}}


def require(value,label):
    if not value:
        raise GateError(label)


def command(args,*,timeout=30,env=None,stdin=None):
    result=subprocess.run([str(x) for x in args],input=stdin,capture_output=True,timeout=timeout,env=env)
    require(result.returncode==0,"HA command failed: "+str(args[0])+"/"+str(args[1]))
    return result.stdout.decode().strip()


def wait_for(probe,label,seconds=45):
    deadline=monotonic()+seconds
    while monotonic()<deadline:
        try:
            if probe(): return
        except (GateError,OSError,subprocess.SubprocessError):
            pass
        sleep(.5)
    raise GateError(label)


def stage(name,files,uid,gid):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w") as archive:
        for path,filename,mode in files:
            raw=Path(path).read_bytes()
            info=tarfile.TarInfo(filename);info.size=len(raw);info.mode=mode;info.uid=uid;info.gid=gid
            archive.addfile(info,io.BytesIO(raw))
    command(["docker","cp","-a","-",name+":/tmp"],stdin=buf.getvalue())


def cert(root,name,host):
    public,private=root/(name+".crt"),root/(name+".key")
    command(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
             "-subj","/CN="+host,"-addext","subjectAltName=IP:127.0.0.1,DNS:"+host,
             "-keyout",private,"-out",public])
    private.chmod(0o600)
    return public,private


def fence_and_promote(primary,standby,old_writer_denied,new_writer_ready,check,during_fence):
    """Disposable lab fence. Never promote while the old writer appears live."""
    command(["docker","kill","--signal","KILL",primary])
    check("old_writer_stopped",command(["docker","inspect","-f","{{.State.Running}}",primary])=="false"
          and old_writer_denied())
    during_fence()
    command(["docker","exec","-u","postgres",standby,"pg_ctl","-D",DATA,"promote","-w","-t","20"],timeout=30)
    wait_for(new_writer_ready,"Standby promotion")


def run(root,cred_root):
    psql=shutil.which("psql")
    require(psql,"PostgreSQL client required")
    tag=secrets.token_hex(6)
    primary,standby,backup,network,volume=["agentic-ha-"+x+"-"+tag for x in ("primary","standby","backup","net","data")]
    replacement,backup2,volume2=["agentic-ha-"+x+"-"+tag for x in ("replacement","backup2","data2")]
    primary_cert,primary_key=cert(root,"primary","primary")
    standby_cert,standby_key=cert(root,"standby","standby")
    replacement_cert,replacement_key=cert(root,"replacement","replacement")
    passwords={u:secrets.token_hex(24) for u in ("postgres","agentic_worker","agentic_reviewer",
             "agentic_operator","agentic_auditor","agentic_replica","agentic_ha_observer")}
    checks=[]
    def check(label,result):
        require(result,label);checks.append(label)
    command(["docker","pull",IMAGE],timeout=240)
    ids=command(["docker","run","--rm","--network","none","--entrypoint","sh",IMAGE,
                 "-c","id -u postgres; id -g postgres"]).splitlines()
    uid,gid=map(int,ids)
    primary_creds=cred_root/"primary";primary_creds.mkdir(mode=0o700)
    standby_creds=cred_root/"standby";standby_creds.mkdir(mode=0o700)
    replacement_creds=cred_root/"replacement";replacement_creds.mkdir(mode=0o700)
    replica_pass=cred_root/"replication.pgpass"
    fd=os.open(replica_pass,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w",encoding="ascii") as f:
        f.write("primary:5432:replication:agentic_replica:"+passwords["agentic_replica"]+"\n")
    conn="host=primary port=5432 user=agentic_replica sslmode=verify-full sslrootcert=/tmp/primary-ca.crt passfile=/tmp/replication.pgpass application_name=agentic_standby"
    pgargs=[IMAGE,"postgres","-c","ssl=on","-c","ssl_cert_file=/tmp/db.crt",
            "-c","ssl_key_file=/tmp/db.key","-c","ssl_min_protocol_version=TLSv1.2",
            "-c","wal_level=replica","-c","max_wal_senders=5","-c","hot_standby=on"]
    def endpoint(name):
        addr=command(["docker","port",name,"5432/tcp"])
        require(re.fullmatch(r"127\.0\.0\.1:[0-9]+",addr),"PostgreSQL bind mismatch")
        return addr.split(":")[1]
    def config(port,ca,directory,user):
        path=private_pgpass(directory,port,user,passwords[user])
        return {"PGHOST":"127.0.0.1","PGPORT":port,"PGDATABASE":"postgres","PGUSER":user,
                "PGPASSFILE":str(path),"PGSSLMODE":"verify-full","PGSSLROOTCERT":str(ca)}
    def observer(env):
        return Endpoint(env["PGHOST"],int(env["PGPORT"]),env["PGSSLROOTCERT"],env["PGPASSFILE"])
    def query(sql,env):
        return command([psql,"-X","-qAt","-w","-v","ON_ERROR_STOP=1"],stdin=sql.encode(),
                       env={"PATH":os.defpath,"PGCONNECT_TIMEOUT":"2","PGGSSENCMODE":"disable",
                            "PGOPTIONS":"-c statement_timeout=5000 -c lock_timeout=3000",**env},timeout=8)
    def denied(sql,env):
        try: query(sql,env)
        except GateError:return True
        return False
    try:
        command(["docker","network","create",network])
        command(["docker","volume","create",volume])
        command(["docker","run","--rm","--network","none","--user","root","-v",volume+":/replica",
                 "--entrypoint","chown",IMAGE,str(uid)+":"+str(gid),"/replica"])
        command(["docker","create","--name",primary,"--network",network,"--network-alias","primary",
                 "-p","127.0.0.1::5432","--env","POSTGRES_PASSWORD","--env","POSTGRES_HOST_AUTH_METHOD",*pgargs],
                env={**os.environ,"POSTGRES_PASSWORD":passwords["postgres"],"POSTGRES_HOST_AUTH_METHOD":"scram-sha-256"})
        stage(primary,[(primary_cert,"db.crt",0o644),(primary_key,"db.key",0o600)],uid,gid)
        command(["docker","start",primary])
        pport=endpoint(primary)
        penv={u:config(pport,primary_cert,primary_creds,u) for u in passwords if u!="agentic_replica"}
        pa=penv["postgres"]
        wait_for(lambda:query("SELECT 1;",pa)=="1","Primary startup")
        command(["docker","exec","-u","postgres",primary,"sh","-c",
                'set -eu; { printf "%s\\n" "hostnossl all all all reject" "hostnossl replication all all reject" "hostssl replication agentic_replica all scram-sha-256"; cat "$PGDATA/pg_hba.conf"; } > "$PGDATA/pg_hba.new"; mv "$PGDATA/pg_hba.new" "$PGDATA/pg_hba.conf"'])
        require(query("SELECT pg_reload_conf();",pa)=="t","Primary HBA reload")
        wait_for(lambda:denied("SELECT 1;",{**pa,"PGSSLMODE":"disable"}),"Plaintext primary connection not denied")
        check("primary_verified_tls",query("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid();",pa)=="t")
        roles=["CREATE ROLE agentic_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;"]
        for user in ("agentic_worker","agentic_reviewer","agentic_operator","agentic_auditor","agentic_replica","agentic_ha_observer"):
            roles.append("CREATE ROLE "+user+" LOGIN "+("REPLICATION " if user=="agentic_replica" else "")+
                         "PASSWORD '"+passwords[user]+"';")
        query(" ".join(roles),pa)
        query((ROOT/"integrations/enterprise/schema.sql").read_text(),pa)
        query("GRANT pg_monitor TO agentic_ha_observer; "
              "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO agentic_ha_observer;",pa)
        # Physical base backup over separately verified TLS to a dedicated volume.
        command(["docker","create","--name",backup,"--network",network,"--user","postgres",
                 "-v",volume+":/replica","--entrypoint","pg_basebackup",IMAGE,
                 "-D","/replica","-R","-X","stream","--checkpoint=fast","-d",conn])
        stage(backup,[(primary_cert,"primary-ca.crt",0o644),(replica_pass,"replication.pgpass",0o600)],uid,gid)
        command(["docker","start","-a",backup],timeout=120)
        require(command(["docker","inspect","-f","{{.State.ExitCode}}",backup])=="0","Base backup failed")
        command(["docker","create","--name",standby,"--network",network,"--network-alias","standby",
                 "-p","127.0.0.1::5432","-v",volume+":"+DATA,*pgargs])
        stage(standby,[(standby_cert,"db.crt",0o644),(standby_key,"db.key",0o600),
                       (primary_cert,"primary-ca.crt",0o644),(replica_pass,"replication.pgpass",0o600)],uid,gid)
        command(["docker","start",standby])
        sport=endpoint(standby)
        senv={u:config(sport,standby_cert,standby_creds,u) for u in passwords if u!="agentic_replica"}
        sa=senv["postgres"]
        wait_for(lambda:query("SELECT pg_is_in_recovery();",sa)=="t","Standby startup")
        check("standby_verified_tls",query("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid();",sa)=="t")
        check("standby_plaintext_denied",denied("SELECT 1;",{**sa,"PGSSLMODE":"disable"}))
        wait_for(lambda:query("SELECT count(*) FROM pg_stat_replication WHERE application_name='agentic_standby' AND state='streaming';",pa)=="1",
                 "Standby streaming")
        check("replication_verified_tls",query("SELECT ssl FROM pg_stat_ssl WHERE pid IN (SELECT pid FROM pg_stat_replication WHERE application_name='agentic_standby');",pa)=="t")
        query("ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (agentic_standby)';",pa)
        query("ALTER SYSTEM SET synchronous_commit = 'remote_apply';",pa)
        query("SELECT pg_reload_conf();",pa)
        wait_for(lambda:query("SELECT sync_state FROM pg_stat_replication WHERE application_name='agentic_standby';",pa)=="sync"
                 and query("SHOW synchronous_commit;",pa)=="remote_apply","Synchronous remote application")
        check("synchronous_remote_apply",True)
        principal="spire-finance";p=fingerprint(principal);a=fingerprint(PROPOSAL)
        grant1,grant2,grant3,nonce1=[secrets.token_hex(32) for _ in range(4)]
        query("INSERT INTO agentic.claim_limits(principal,max_claims,window_seconds) VALUES ('"+p+"',2,600);",pa)
        for grant in (grant1,grant2,grant3):
            query("INSERT INTO agentic.grants(id,principal,proposal,expires_at) VALUES ('"+grant+"','"+p+"','"+a+"',now()+interval '10 minutes');",pa)
        ledger=PostgresLedger(psql,penv["agentic_worker"])
        check("uncertain_claim_committed",ledger.claim(grant1,principal,PROPOSAL,nonce1))
        # Keep authentication and policy synthetic, exercise the real dispatch and ledger.
        class Identity:
            def authenticate(self,mount,jwt):
                return principal
        class Policy:
            def allow(self,actor,proposal):
                return actor==principal and proposal==PROPOSAL
        pins={k:secrets.token_hex(32) for k in ("spire","keycloak")}
        def dispatch(db,grant):
            runtime=FederatedRuntime(Identity(),Policy(),db,pins)
            return runtime.dispatch({"issuer":"spire","jwt":"synthetic","grant":grant,
                                     "proposal":PROPOSAL},pins["spire"])
        check("completed_grant_committed",dispatch(ledger,grant2)==
              {"status":"ALLOW","result":{"synthetic_balance":1000}})
        check("shared_quota_enforced",not ledger.claim(grant3,principal,PROPOSAL,secrets.token_hex(32)))
        check("stop_committed",query("SELECT agentic.stop_runtime();",penv["agentic_operator"])=="t")
        def snapshot(env):
            return tuple(query(sql,env) for sql in (
                "SELECT id||':'||state FROM agentic.grants ORDER BY id;",
                "SELECT grant_id||':'||event_type||':'||database_actor FROM agentic.events ORDER BY event_id;",
                "SELECT principal||':'||used FROM agentic.claim_limits ORDER BY principal;",
                "SELECT stopped_at IS NOT NULL FROM agentic.runtime_control;",
                "SELECT event_type||':'||database_actor FROM agentic.control_events ORDER BY event_id;"))
        expected=snapshot(pa)
        check("standby_exact_committed_state",snapshot(sa)==expected)
        check("read_only_primary_standby_probe",probe(observer(penv["agentic_ha_observer"]),
              observer(senv["agentic_ha_observer"]),"agentic_standby","primary")["status"]=="OBSERVED_SYNCHRONOUS_REPLICATION")
        check("observer_runtime_mutation_denied",denied("SELECT agentic.stop_runtime();",penv["agentic_ha_observer"])
              and denied("SELECT agentic.stop_runtime();",senv["agentic_ha_observer"]) and snapshot(pa)==expected)
        check("standby_read_only",denied("SELECT agentic.stop_runtime();",senv["agentic_operator"]))
        # The old writer is killed and independently observed stopped BEFORE any
        # promotion. This is disposable container fencing, not a production quorum.
        def during_fence():
            check("dispatch_closed_while_fenced",dispatch(ledger,grant3)==
                  {"status":"ERROR","reason":"dependency_or_request_rejected"})
            check("no_standby_mutation_during_gap",snapshot(sa)==expected)
        fence_and_promote(primary,standby,lambda:denied("SELECT 1;",pa),
                          lambda:query("SELECT pg_is_in_recovery();",sa)=="f",check,during_fence)
        check("promoted_state_exact",snapshot(sa)==expected)
        new=PostgresLedger(psql,senv["agentic_worker"])
        check("dispatch_denies_after_promotion",all(dispatch(new,g)==
              {"status":"DENY","reason":"grant_unavailable"} for g in (grant1,grant2,grant3)))
        check("uncertain_replay_denied",not new.claim(grant1,principal,PROPOSAL,secrets.token_hex(32)))
        check("completed_replay_denied",not new.claim(grant2,principal,PROPOSAL,secrets.token_hex(32)))
        check("new_claim_denied_after_stop",not new.claim(grant3,principal,PROPOSAL,secrets.token_hex(32)))
        # Idempotent operator call is a permitted write function; it must not
        # alter the stop audit, quota or uncertain grant after promotion.
        query("SELECT agentic.stop_runtime();",senv["agentic_operator"])
        check("stop_audit_idempotent_after_promotion",snapshot(sa)==expected)
        check("old_writer_remains_stopped",command(["docker","inspect","-f","{{.State.Running}}",primary])=="false")
        # Rebuild a fresh standby from the promoted writer, never restart the
        # fenced stale primary. The separate volume and TLS identity prevent
        # reuse of the old timeline. No automated failback or quorum asserted.
        command(["docker","volume","create",volume2])
        command(["docker","run","--rm","--network","none","--user","root","-v",volume2+":/replica",
                 "--entrypoint","chown",IMAGE,str(uid)+":"+str(gid),"/replica"])
        second_pass=cred_root/"replacement.pgpass"
        fd=os.open(second_pass,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w",encoding="ascii") as f:
            f.write("standby:5432:replication:agentic_replica:"+passwords["agentic_replica"]+"\n")
        new_conn="host=standby port=5432 user=agentic_replica sslmode=verify-full sslrootcert=/tmp/promoted-ca.crt passfile=/tmp/replacement.pgpass application_name=agentic_replacement"
        command(["docker","create","--name",backup2,"--network",network,"--user","postgres",
                 "-v",volume2+":/replica","--entrypoint","pg_basebackup",IMAGE,
                 "-D","/replica","-R","-X","stream","--checkpoint=fast","-d",new_conn])
        stage(backup2,[(standby_cert,"promoted-ca.crt",0o644),(second_pass,"replacement.pgpass",0o600)],uid,gid)
        command(["docker","start","-a",backup2],timeout=120)
        check("replacement_basebackup_completed",command(["docker","inspect","-f","{{.State.ExitCode}}",backup2])=="0")
        command(["docker","create","--name",replacement,"--network",network,"--network-alias","replacement",
                 "-p","127.0.0.1::5432","-v",volume2+":"+DATA,*pgargs])
        stage(replacement,[(replacement_cert,"db.crt",0o644),(replacement_key,"db.key",0o600),
                           (standby_cert,"promoted-ca.crt",0o644),(second_pass,"replacement.pgpass",0o600)],uid,gid)
        command(["docker","start",replacement])
        rport=endpoint(replacement)
        renv={u:config(rport,replacement_cert,replacement_creds,u) for u in passwords if u!="agentic_replica"}
        ra=renv["postgres"]
        wait_for(lambda:query("SELECT pg_is_in_recovery();",ra)=="t","Replacement standby startup")
        wait_for(lambda:query("SELECT count(*) FROM pg_stat_replication WHERE application_name='agentic_replacement' AND state='streaming';",sa)=="1",
                 "Replacement streaming")
        check("replacement_replication_verified_tls",query("SELECT ssl FROM pg_stat_ssl WHERE pid IN (SELECT pid FROM pg_stat_replication WHERE application_name='agentic_replacement');",sa)=="t"
              and query("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid();",ra)=="t")
        query("ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (agentic_replacement)';",sa)
        query("ALTER SYSTEM SET synchronous_commit = 'remote_apply';",sa)
        query("SELECT pg_reload_conf();",sa)
        wait_for(lambda:query("SELECT sync_state FROM pg_stat_replication WHERE application_name='agentic_replacement';",sa)=="sync"
                 and query("SHOW synchronous_commit;",sa)=="remote_apply","Replacement synchronous application")
        check("replacement_synchronous_remote_apply",True)
        check("replacement_exact_committed_state",snapshot(ra)==expected and
              denied("SELECT agentic.stop_runtime();",renv["agentic_operator"]))
        check("read_only_replacement_probe",probe(observer(senv["agentic_ha_observer"]),
              observer(renv["agentic_ha_observer"]),"agentic_replacement","standby")["status"]=="OBSERVED_SYNCHRONOUS_REPLICATION")
        # Exercise a second controlled failure with both previous writers fenced.
        command(["docker","kill","--signal","KILL",standby])
        check("both_prior_writers_fenced",all(command(["docker","inspect","-f","{{.State.Running}}",name])=="false"
              for name in (primary,standby)) and denied("SELECT 1;",sa) and denied("SELECT 1;",pa))
        command(["docker","exec","-u","postgres",replacement,"pg_ctl","-D",DATA,"promote","-w","-t","20"],timeout=30)
        wait_for(lambda:query("SELECT pg_is_in_recovery();",ra)=="f","Replacement promotion")
        check("second_promotion_exact_state",snapshot(ra)==expected)
        third=PostgresLedger(psql,renv["agentic_worker"])
        check("second_promotion_stop_and_replay_denied",all(not third.claim(g,principal,PROPOSAL,secrets.token_hex(32))
              for g in (grant1,grant2,grant3)))
        query("SELECT agentic.stop_runtime();",renv["agentic_operator"])
        check("second_promotion_idempotent_stop",snapshot(ra)==expected and all(
              command(["docker","inspect","-f","{{.State.Running}}",name])=="false" for name in (primary,standby)))
    finally:
        for name in (backup2,replacement,backup,standby,primary):
            subprocess.run(["docker","rm","-f","-v",name],capture_output=True,timeout=30)
        for vol in (volume2,volume):
            subprocess.run(["docker","volume","rm",vol],capture_output=True,timeout=30)
        subprocess.run(["docker","network","rm",network],capture_output=True,timeout=30)
    return {"status":"PASSED","scope":"single-host disposable synchronous PostgreSQL replacement standby and two controlled promotions; not production HA",
            "image":IMAGE,"checks":checks,"total":len(checks)}


if __name__=="__main__":
    try:
        with tempfile.TemporaryDirectory(prefix="agentic-pg-ha-") as work,memory_credentials() as cred:
            print(json.dumps(run(Path(work),cred),indent=2))
    except Exception as exc:
        print("PostgreSQL HA lab failed: "+(str(exc) if isinstance(exc,GateError) else type(exc).__name__),file=sys.stderr)
        raise SystemExit(1)
