"""Disposable two-worker federation + external mTLS OPA + PostgreSQL acceptance.

No production data. Docker DB on loopback; same CI UID for service processes.
The DB requires verified TLS; production still needs distinct service UIDs.
"""
import contextlib
import hashlib
import ssl
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
from urllib.error import URLError,HTTPError
from enterprise_runtime import JsonTLS,fingerprint,PostgresLedger
from gate_core import GateError
from federation import port,process,wait,need
from integrations.community.lab_credentials import private_pgpass, memory_credentials
from integrations.community.failover_lab import kill_after_claim

ROOT=Path(__file__).resolve().parents[2]
IMAGE="postgres@sha256:868b5ee219026c0f34c99d696d4494ccb3705cf1a18bed1e0b9de64d9c011ccd"
PROPOSAL={"tool":"balance","args":{"account":"alpha"}}


def command(args,**kw):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=kw.pop("timeout",30),**kw)
    code=re.search(r"(?:ERROR|FATAL):\s+([0-9A-Z]{5})(?=[:\s]|$)",p.stderr)
    need(p.returncode==0,"Enterprise lab command failed: "+str(args[0])+(" SQLSTATE "+code.group(1) if code else ""))
    return p.stdout.strip()


@contextlib.contextmanager
def setup(root,opa,base,cert,key,check):
    work=root/"enterprise";work.mkdir(mode=0o700)
    psql=shutil.which("psql")
    need(bool(psql),"psql client unavailable")
    name="agentic-pg-"+secrets.token_hex(6)
    admin_pw,worker_pw,reviewer_pw,auditor_pw,operator_pw=[secrets.token_hex(24) for _ in range(5)]
    command(["docker","pull",IMAGE],timeout=240)
    credentials=memory_credentials()
    credential_root=credentials.__enter__()
    try:
        db_cert,db_key=work/"database.pem",work/"database.key"
        command(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=agentic-db",
                 "-addext","subjectAltName=IP:127.0.0.1","-keyout",db_key,"-out",db_cert])
        db_key.chmod(0o600)
        # Copy disposable server certificate into the image filesystem before startup.
        command(["docker","create","--name",name,"-p","127.0.0.1::5432","--env","POSTGRES_PASSWORD","--env","POSTGRES_HOST_AUTH_METHOD",
                 IMAGE,"postgres","-c","ssl=on","-c","ssl_cert_file=/tmp/agentic-db.crt",
                 "-c","ssl_key_file=/tmp/agentic-db.key","-c","ssl_min_protocol_version=TLSv1.2"],
                env={**os.environ,"POSTGRES_PASSWORD":admin_pw,"POSTGRES_HOST_AUTH_METHOD":"scram-sha-256"})
        # PostgreSQL accepts root-owned 0640 key accessible to the postgres group.
        # Prepare a tiny tar stream with the image's actual postgres UID/GID.
        import io,tarfile
        ids=command(["docker","run","--rm","--network","none","--entrypoint","sh",IMAGE,
                     "-c","id -u postgres; id -g postgres"]).splitlines()
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode="w") as archive:
            for src,dst,mode in ((db_cert,"agentic-db.crt",0o644),(db_key,"agentic-db.key",0o600)):
                raw=Path(src).read_bytes()
                info=tarfile.TarInfo(dst);info.size=len(raw);info.mode=mode
                info.uid=int(ids[0]);info.gid=int(ids[1]);archive.addfile(info,io.BytesIO(raw))
        copied=subprocess.run(["docker","cp","-a","-",name+":/tmp"],input=buf.getvalue(),capture_output=True,timeout=20)
        need(copied.returncode==0,"DB TLS key copy")
        command(["docker","start",name])
        addr=command(["docker","port",name,"5432/tcp"])
        need(bool(re.fullmatch(r"127\.0\.0\.1:\d+",addr)),"DB bind mismatch")
        dbport=addr.split(":")[1]
        def db_env(user,password):
            pgpass=private_pgpass(credential_root, dbport, user, password)
            return {"PGHOST":"127.0.0.1","PGPORT":dbport,"PGDATABASE":"postgres",
                    "PGUSER":user,"PGPASSFILE":str(pgpass),"PGSSLMODE":"verify-full","PGSSLROOTCERT":str(db_cert)}
        admin_env=db_env("postgres",admin_pw)
        worker_env=db_env("agentic_worker",worker_pw)
        reviewer_env=db_env("agentic_reviewer",reviewer_pw)
        auditor_env=db_env("agentic_auditor",auditor_pw)
        operator_env=db_env("agentic_operator",operator_pw)
        def query(sql,env=admin_env):
            return command([psql,"-X","-qAt","-w","-v","ON_ERROR_STOP=1","-v","VERBOSITY=sqlstate"],input=sql,
                           env={"PATH":os.defpath,"PGCONNECT_TIMEOUT":"2","PGGSSENCMODE":"disable",**env})
        for _ in range(80):
            try:
                if query("SELECT 1;")=="1":break
            except GateError:
                pass
            time.sleep(.25)
        else:
            raise GateError("PostgreSQL not ready")
        # Server refuses plaintext TCP even if a different client bypasses libpq settings.
        command(["docker","exec","-u","postgres",name,"sh","-c",
                 'set -eu; { printf "%s\n" "hostnossl all all all reject"; cat "$PGDATA/pg_hba.conf"; } > "$PGDATA/pg_hba.new"; mv "$PGDATA/pg_hba.new" "$PGDATA/pg_hba.conf"'])
        need(query("SELECT pg_reload_conf();")=="t","Database HBA reload")
        for _ in range(20):
            try:
                query("SELECT 1;",{**admin_env,"PGSSLMODE":"disable"})
            except GateError:
                check("database_plaintext_denied",True);break
            time.sleep(.25)
        else:
            raise GateError("Plaintext DB connection accepted")
        query("CREATE ROLE agentic_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE; CREATE ROLE agentic_worker LOGIN PASSWORD '"+worker_pw+"'; CREATE ROLE agentic_reviewer LOGIN PASSWORD '"+reviewer_pw+"'; CREATE ROLE agentic_auditor LOGIN PASSWORD '"+auditor_pw+"'; CREATE ROLE agentic_operator LOGIN PASSWORD '"+operator_pw+"';")
        query((ROOT/"integrations/enterprise/schema.sql").read_text())
        check("database_verified_tls",query("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid();")=="t")
        check("database_schema_non_superuser",query("SELECT NOT rolsuper FROM pg_roles WHERE rolname='agentic_owner';")=="t")
        try:
            query("SELECT 1;",{**worker_env,"PGSSLROOTCERT":str(cert)})
        except GateError:
            check("database_untrusted_ca_denied",True)
        else:
            raise GateError("Untrusted DB CA accepted")
        try:
            query("SELECT agentic.approve_guarded('"+("a"*64)+"','"+("b"*64)+"','"+("c"*64)+"');",worker_env)
        except GateError:
            check("worker_cannot_approve",True)
        else:
            raise GateError("Worker can approve")
        try:
            query("SELECT agentic.claim_guarded('"+("a"*64)+"','"+("b"*64)+"','"+("c"*64)+"','"+("d"*64)+"',false);",reviewer_env)
        except GateError:
            check("reviewer_cannot_claim",True)
        else:
            raise GateError("Reviewer can execute")
        try:
            query("SELECT * FROM agentic.grants;",worker_env)
        except GateError:
            check("worker_direct_table_read_denied",True)
        else:
            raise GateError("Worker can access grant table")
        try:
            query("INSERT INTO agentic.grants(id,principal,proposal,expires_at) VALUES ('"+("a"*64)+"','"+("b"*64)+"','"+("c"*64)+"',now());",worker_env)
        except GateError:
            check("worker_direct_grant_creation_denied",True)
        else:
            raise GateError("Worker can create grant")
        def permission_denied(sql, env):
            try:
                query(sql,env)
            except GateError as exc:
                return "SQLSTATE 42501" in str(exc)
            return False
        literal="'"+("a"*64)+"'"
        claim_sql="SELECT agentic.claim_guarded("+",".join([literal]*4)+",false);"
        approve_sql="SELECT agentic.approve_guarded("+",".join([literal]*3)+");"
        complete_sql="SELECT agentic.complete("+",".join([literal]*2)+");"
        check("shared_operator_role_separation",
              all(permission_denied("SELECT agentic.stop_runtime();",env)
                  for env in (worker_env,reviewer_env,auditor_env))
              and all(permission_denied(sql,operator_env) for sql in (
                  claim_sql,approve_sql,complete_sql,"SELECT * FROM agentic.grants;",
                  "UPDATE agentic.runtime_control SET stopped_at=NULL;",
                  "UPDATE agentic.claim_limits SET used=0;",
                  "DELETE FROM agentic.control_events;"))
              and all(permission_denied(sql,env)
                      for env in (worker_env,reviewer_env,auditor_env)
                      for sql in ("UPDATE agentic.runtime_control SET stopped_at=NULL;",
                                  "UPDATE agentic.claim_limits SET used=0;"))
              and query("SELECT to_regprocedure('agentic.claim(text,text,text,text,boolean)') IS NULL "
                        "AND to_regprocedure('agentic.approve(text,text,text)') IS NULL;")=="t")
        client,client_key=work/"client.pem",work/"client.key"
        command(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                 "-subj","/CN=agentic-worker","-addext","extendedKeyUsage=clientAuth",
                 "-keyout",client_key,"-out",client])
        client_key.chmod(0o600)
        peers={};pins={}
        for mount in ("spire","keycloak","reviewer"):
            peer_cert,peer_key=work/(mount+".pem"),work/(mount+".key")
            command(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                     "-subj","/CN="+mount+"-workload","-addext","extendedKeyUsage=clientAuth",
                     "-keyout",peer_key,"-out",peer_cert])
            peer_key.chmod(0o600)
            peers[mount]=(str(peer_cert),str(peer_key))
            pins[mount]=hashlib.sha256(ssl.PEM_cert_to_DER_cert(peer_cert.read_text())).hexdigest()
        peer_ca=work/"workload-ca.pem"
        peer_ca.write_text("".join(Path(pair[0]).read_text() for pair in peers.values()))
        opaport=port(); opaurl=f"https://127.0.0.1:{opaport}"
        with process([opa,"run","--server","--addr",opaurl,"--tls-cert-file",cert,
                      "--tls-private-key-file",key,"--tls-ca-cert-file",client,
                      "--authentication=tls","--authorization=basic","--skip-version-check",
                      ROOT/"integrations/enterprise/runtime.rego",ROOT/"integrations/enterprise/authz.rego"],work) as pdp:
            def probe():
                return JsonTLS(opaurl,str(cert),str(client),str(client_key)).post(
                    "/v1/data/agentic/runtime/allow",{"input":{"principal":"spire-finance","proposal":PROPOSAL}}).get("result") is True
            wait(pdp,probe,"OPA mTLS policy",80)
            try:
                JsonTLS(opaurl,str(cert)).post("/v1/data/agentic/runtime/allow",{"input":{}})
            except (OSError,URLError):
                check("pdp_client_certificate_required",True)
            else:
                raise GateError("OPA accepted unauthenticated client")
            transport=JsonTLS(opaurl,str(cert),str(client),str(client_key))
            try:
                transport.post("/v1/policies/unauthorized",{})
            except HTTPError as exc:
                check("pdp_management_access_denied",exc.code in (401,403,405))
            else:
                raise GateError("OPA management endpoint allowed")
            check("pdp_unknown_principal_denied",transport.post("/v1/data/agentic/runtime/allow",
                  {"input":{"principal":"unknown","proposal":PROPOSAL}}).get("result") is False)
            def grant(principal,proposal=PROPOSAL,expired=False,review=False):
                gid=secrets.token_hex(32)
                interval="-1 second" if expired else "10 minutes"
                query("INSERT INTO agentic.grants(id,principal,proposal,expires_at,state,requires_review) VALUES ('"+
                      gid+"','"+fingerprint(principal)+"','"+fingerprint(proposal)+"',now()+interval '"+interval+"','"+("PENDING" if review else "READY")+"',"+("true" if review else "false")+");")
                return gid
            def state(gid):
                return query("SELECT state FROM agentic.grants WHERE id='"+gid+"';")
            @contextlib.contextmanager
            def worker(label,mount,*,bad_pdp=False,bad_db=False,review=False,with_process=False):
                listen=port()
                db=worker_env.copy()
                if bad_db:
                    db["PGPORT"]="1"
                cfg={"broker":{"base":base,"ca":str(cert)},
                     "pdp":{"base":"https://127.0.0.1:1" if bad_pdp else opaurl,
                            "ca":str(cert),"cert":str(client),"key":str(client_key)},
                     "database":{"psql":psql,"env":db},"listen":["127.0.0.1",listen],
                     "cert":str(cert),"key":str(key),"peer_ca":str(peer_ca),"peer_pins":{k:pins[k] for k in ("spire","keycloak")}}
                if review:
                    del cfg["database"]
                    cfg["reviewer_pin"]=pins["reviewer"]
                    cfg["reviewer_database"]={"psql":psql,"env":reviewer_env}
                path=work/(label+".json");path.write_text(json.dumps(cfg));path.chmod(0o600)
                with process([sys.executable,ROOT/"enterprise_runtime.py","--config",path],work) as proc:
                    url=f"https://127.0.0.1:{listen}"
                    service=JsonTLS(url,str(cert),*peers[mount])
                    def ready():
                        return service.post("/invoke",{}).get("status")=="ERROR"
                    wait(proc,ready,"Runtime replica",80)
                    yield (service,url,proc) if with_process else (service,url)
            def acceptance(mount,jwt,wrong):
                principal=mount+"-finance"
                def request(gid,credential=jwt,proposal=PROPOSAL,issuer=mount):
                    return {"issuer":issuer,"jwt":credential,"grant":gid,"proposal":proposal}
                def record(label,condition):
                    check("distributed_"+mount+"_"+label,condition)
                with worker(mount+"-a",mount,with_process=True) as (a_service,url,a_process),worker(mount+"-b",mount) as (b_service,_):
                    a=lambda value:a_service.post("/invoke",value)
                    b=lambda value:b_service.post("/invoke",value)
                    gid=grant(principal)
                    digest=fingerprint(principal)
                    record("shared_budget_missing_policy_denied",
                           a(request(gid))["status"]=="DENY" and state(gid)=="READY"
                           and query("SELECT count(*) FROM agentic.claim_limits WHERE principal='"+digest+"';")=="0")
                    query("INSERT INTO agentic.claim_limits(principal,max_claims,window_seconds) VALUES ('"+
                          digest+"',100,600);")
                    payment={"tool":"payment","args":{"account":"alpha","amount":25}}
                    record("misissued_unreviewed_payment_denied",a(request(grant(principal,payment),proposal=payment))["status"]=="DENY")
                    pgid=grant(principal,payment,review=True)
                    payload={"grant":pgid,"principal":principal,"proposal":payment}
                    record("unapproved_payment_denied",a(request(pgid,proposal=payment))["status"]=="DENY" and state(pgid)=="PENDING")
                    record("agent_cannot_review",a_service.post("/review",payload)["status"]=="DENY")
                    with worker(mount+"-review","reviewer",review=True) as (reviewer,_):
                        record("changed_approval_denied",reviewer.post("/review",{**payload,"proposal":{"tool":"payment","args":{"account":"alpha","amount":26}}})["status"]=="DENY")
                        record("human_review_role_approved",reviewer.post("/review",payload)["status"]=="APPROVED" and state(pgid)=="READY")
                        record("approval_replay_denied",reviewer.post("/review",payload)["status"]=="DENY")
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        results=[pool.submit(x,request(pgid,proposal=payment)) for x in (a,b)]
                        decisions=sorted(x.result()["status"] for x in results)
                    record("approved_simulation_once",decisions==["ALLOW","DENY"] and state(pgid)=="COMPLETE")
                    audit=query("SELECT string_agg(event_type||\':\'||database_actor,\',\' ORDER BY event_id) FROM agentic.events WHERE grant_id=\'"+pgid+"\';",auditor_env)
                    record("durable_audit_order",audit=="ISSUED:postgres,APPROVED:agentic_reviewer,CLAIMED:agentic_worker,COMPLETE:agentic_worker")
                    for role_env in (worker_env,reviewer_env,auditor_env):
                        try:
                            query("DELETE FROM agentic.events WHERE grant_id=\'"+pgid+"\';",role_env)
                        except GateError:
                            pass
                        else:
                            raise GateError("Audit deletion accepted")
                    record("audit_mutation_denied",True)
                    try:
                        JsonTLS(url,str(cert)).post("/invoke",request(gid))
                    except (OSError,URLError):
                        record("inbound_client_cert_required",state(gid)=="READY")
                    else:
                        raise GateError("Runtime accepted connection without client certificate")
                    other="spire" if mount=="keycloak" else "keycloak"
                    wrong_peer=JsonTLS(url,str(cert),*peers[other])
                    record("stolen_jwt_wrong_peer_denied",wrong_peer.post("/invoke",request(gid))["status"]=="DENY" and state(gid)=="READY")
                    record("wrong_issuer_or_claim_denied",a(request(gid,wrong))["status"]!="ALLOW" and state(gid)=="READY")
                    record("tampered_signature_denied",a(request(gid,jwt.rsplit(".",1)[0]+".AAAA"))["status"]!="ALLOW" and state(gid)=="READY")
                    record("tenant_override_denied",a(request(gid,proposal={"tool":"balance","args":{"account":"beta"}}))["status"]=="DENY" and state(gid)=="READY")
                    record("identity_field_denied",a({**request(gid),"principal":"other"})["status"]!="ALLOW" and state(gid)=="READY")
                    record("cross_principal_grant_denied",a(request(grant("other-principal")))["status"]=="DENY")
                    record("expired_grant_denied",a(request(grant(principal,expired=True)))["status"]=="DENY")
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        results=[pool.submit(x,request(gid)) for x in (a,b)]
                        outcomes=sorted(x.result()["status"] for x in results)
                    record("atomic_cross_replica_claim",outcomes==["ALLOW","DENY"] and state(gid)=="COMPLETE")
                    record("cross_replica_replay_denied",b(request(gid))["status"]=="DENY")
                    # The disposable owner sets a one-claim budget only for this identity.
                    # Distinct grant IDs make a per-replica counter or replay-only gate fail the test.
                    query("UPDATE agentic.claim_limits SET max_claims=1,used=0,window_started_at=NULL "
                          "WHERE principal='"+digest+"';")
                    other_digest=fingerprint(other+"-finance")
                    other_before=query("SELECT used FROM agentic.claim_limits WHERE principal='"+other_digest+"';")
                    left,right=grant(principal),grant(principal)
                    wrong_grant=grant("other-principal")
                    need(a(request(wrong_grant))["status"]=="DENY" and state(wrong_grant)=="READY"
                         and query("SELECT used FROM agentic.claim_limits WHERE principal='"+digest+"';")=="0",
                         "Rejected grant charged shared quota")
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        results=[pool.submit(a,request(left)),pool.submit(b,request(right))]
                        statuses=[item.result()["status"] for item in results]
                    denied=right if statuses==["ALLOW","DENY"] else left
                    winner=left if denied==right else right
                    record("shared_budget_atomic_distinct_grants",sorted(statuses)==["ALLOW","DENY"]
                           and state(denied)=="READY" and state(winner)=="COMPLETE"
                           and query("SELECT used FROM agentic.claim_limits WHERE principal='"+digest+"';")=="1"
                           and query("SELECT used FROM agentic.claim_limits WHERE principal='"+other_digest+"';")==other_before
                           and query("SELECT string_agg(event_type,',' ORDER BY event_id) FROM agentic.events WHERE grant_id='"+denied+"';",auditor_env)=="ISSUED")
                    with worker(mount+"-quota-restart",mount) as (replacement_worker,_):
                        record("shared_budget_new_worker_cannot_reset",
                               replacement_worker.post("/invoke",request(denied))["status"]=="DENY"
                               and state(denied)=="READY")
                    # Simulate rollback and elapsed time with the trusted lab owner;
                    # no worker can change the clock or quota. No sleep/boundary race.
                    query("UPDATE agentic.claim_limits SET used=0,window_started_at=clock_timestamp()+interval '10 minutes' "
                          "WHERE principal='"+digest+"';")
                    backward_denied=b(request(denied))["status"]=="DENY" and state(denied)=="READY"
                    query("UPDATE agentic.claim_limits SET used=1,window_started_at=clock_timestamp()-interval '601 seconds' "
                          "WHERE principal='"+digest+"';")
                    record("shared_budget_clock_rollback_and_elapsed_window",
                           backward_denied and b(request(denied))["status"]=="ALLOW" and state(denied)=="COMPLETE"
                           and query("SELECT used FROM agentic.claim_limits WHERE principal='"+digest+"';")=="1")
                    query("UPDATE agentic.claim_limits SET max_claims=100,used=0,window_started_at=NULL "
                          "WHERE principal='"+digest+"';")
                    pending=grant(principal)
                    ledger=PostgresLedger(psql,worker_env)
                    record("uncertain_claim_retained",ledger.claim(pending,principal,PROPOSAL,secrets.token_hex(32))
                           and a(request(pending))["status"]=="DENY" and state(pending)=="CLAIMED")
                    # Only the isolated lab admin creates a transient, exact-grant
                    # completion delay. Production SQL and grants are unchanged.
                    crash_grant=grant(principal)
                    query("CREATE FUNCTION agentic.lab_hold_completion() RETURNS trigger "
                          "LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $lab$ "
                          "BEGIN IF NEW.id = '"+crash_grant+"' THEN PERFORM pg_catalog.pg_sleep(10); "
                          "END IF; RETURN NEW; END; $lab$; "
                          "CREATE TRIGGER lab_hold_completion BEFORE UPDATE OF state ON agentic.grants "
                          "FOR EACH ROW WHEN (NEW.state='COMPLETE') EXECUTE FUNCTION agentic.lab_hold_completion();")
                    try:
                        record("abrupt_worker_loss_after_claim",kill_after_claim(a_process,
                               lambda:a(request(crash_grant)),lambda:state(crash_grant)))
                    finally:
                        query("DROP TRIGGER lab_hold_completion ON agentic.grants; "
                              "DROP FUNCTION agentic.lab_hold_completion();")
                    record("crash_claim_remains_uncertain",state(crash_grant)=="CLAIMED")
                    record("surviving_worker_denies_uncertain_replay",b(request(crash_grant))["status"]=="DENY"
                           and state(crash_grant)=="CLAIMED")
                    events=query("SELECT string_agg(event_type,',' ORDER BY event_id) FROM agentic.events WHERE grant_id='"+crash_grant+"';",auditor_env)
                    record("crash_preserves_durable_audit",events=="ISSUED,CLAIMED")
                    fresh=grant(principal)
                    record("surviving_worker_serves_fresh_grant",b(request(fresh))["status"]=="ALLOW" and state(fresh)=="COMPLETE")
                with worker(mount+"-restart",mount) as (restarted,_):
                    record("restart_replay_denied",restarted.post("/invoke",request(gid))["status"]=="DENY")
                    record("replacement_denies_crash_replay",restarted.post("/invoke",request(crash_grant))["status"]=="DENY" and state(crash_grant)=="CLAIMED")
                    replacement=grant(principal)
                    record("replacement_serves_fresh_grant",restarted.post("/invoke",request(replacement))["status"]=="ALLOW" and state(replacement)=="COMPLETE")
                outage=grant(principal)
                with worker(mount+"-pdp-outage",mount,bad_pdp=True) as (unavailable,_):
                    record("pdp_outage_fail_closed",unavailable.post("/invoke",request(outage))["status"]=="ERROR" and state(outage)=="READY")
                with worker(mount+"-db-outage",mount,bad_db=True) as (unavailable,_):
                    record("db_outage_fail_closed",unavailable.post("/invoke",request(outage))["status"]=="ERROR" and state(outage)=="READY")
                # Last issuer in the disposable lab; stopping is irreversible through
                # every service role. No production reset or automatic resume path.
                if mount=="keycloak":
                    with worker("stop-a",mount) as (stopping_a,_),worker("stop-b",mount) as (stopping_b,_):
                        first,second=grant(principal),grant(principal)
                        spire_after_stop=grant("spire-finance")
                        query("DELETE FROM agentic.runtime_control;")
                        check("shared_control_missing_fail_closed",
                              stopping_a.post("/invoke",request(first))["status"]=="DENY"
                              and state(first)=="READY" and query("SELECT agentic.stop_runtime();",operator_env)=="f")
                        # Test-only restoration of a missing control row, before STOP.
                        query("INSERT INTO agentic.runtime_control(singleton) VALUES (true);")
                        fresh=grant(principal)
                        need(stopping_b.post("/invoke",request(fresh))["status"]=="ALLOW","Pre-stop positive")
                        before=grant(principal)
                        nonce=secrets.token_hex(32)
                        need(ledger.claim(before,principal,PROPOSAL,nonce),"Pre-stop uncertain claim")
                        review_grant=grant(principal,payment,review=True)
                        need(query("SELECT agentic.stop_runtime();",operator_env)=="t","Operator stop failed")
                        check("shared_stop_two_workers",
                              stopping_a.post("/invoke",request(first))["status"]=="DENY"
                              and stopping_b.post("/invoke",request(second))["status"]=="DENY"
                              and state(first)==state(second)=="READY"
                              and not ledger.claim(spire_after_stop,"spire-finance",PROPOSAL,secrets.token_hex(32))
                              and state(spire_after_stop)=="READY")
                        with worker("stop-review","reviewer",review=True) as (stopped_reviewer,_):
                            check("shared_stop_review_and_inflight_audit",
                                  stopped_reviewer.post("/review",{"grant":review_grant,"principal":principal,"proposal":payment})["status"]=="DENY"
                                  and state(review_grant)=="PENDING"
                                  and ledger.complete(before,nonce) and state(before)=="COMPLETE"
                                  and stopping_b.post("/invoke",request(before))["status"]=="DENY")
                    with worker("stop-restart",mount) as (stopped_replacement,_):
                        check("shared_stop_persists_after_worker_restart",
                              stopped_replacement.post("/invoke",request(first))["status"]=="DENY"
                              and state(first)=="READY")
                    check("shared_stop_idempotent_audited",
                          query("SELECT agentic.stop_runtime();",operator_env)=="t"
                          and query("SELECT string_agg(event_type||':'||database_actor,',' ORDER BY event_id) "
                                    "FROM agentic.control_events;",auditor_env)=="STOPPED:agentic_operator"
                          and query("SELECT stopped_at IS NOT NULL AND stopped_at=(SELECT occurred_at "
                                    "FROM agentic.control_events) FROM agentic.runtime_control;")=="t")
            yield acceptance
    finally:
        try:
            subprocess.run(["docker","rm","-f","-v",name],capture_output=True,timeout=30)
        finally:
            credentials.__exit__(None,None,None)
