"""Real checksum-pinned Wazuh Indexer, isolated synthetic tenant delivery lab.

The manager's localfile correlation and custom indexer projection are separate.
No production endpoint, credentials, manager alert index, or retention claims.
"""
import contextlib
import os
import json
from pathlib import Path
import secrets
import re
import ssl
import socket
import subprocess
import sys
import tempfile
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))

from integrations.wazuh.indexer_delivery import IndexDelivery, Indexer, index_name
from integrations.wazuh.remote_ingest import Store, IntakeError, canonical, decode, NoRedirect

# Docker Hub published linux/amd64 manifest for Wazuh Indexer 4.14.11.
IMAGE = "wazuh/wazuh-indexer@sha256:01f74fed56fd167207da51ec54ae32d1b329e55730fd8310e91fc21ae87aa396"
CONFDIR = "/usr/share/wazuh-indexer/config"


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(args, timeout=30):
    result=subprocess.run(args,capture_output=True,timeout=timeout)
    need(result.returncode==0,"Indexer lab command failed: "+args[0]+"/"+args[1])
    return result.stdout


def certificates(root):
    ca_key,ca=root/"ca-key.pem",root/"ca.pem"
    command(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
             "-subj","/CN=agentic-indexer-ca","-addext","basicConstraints=critical,CA:TRUE",
             "-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",str(ca_key),"-out",str(ca)])
    for name,usage in (("node","serverAuth,clientAuth"),("admin","clientAuth")):
        key,cert,csr,ext=(root/(name+s) for s in ("-key.pem",".pem",".csr",".ext"))
        command(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(key)])
        command(["openssl","req","-new","-key",str(key),"-subj","/CN=agentic-"+name,"-out",str(csr)])
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                       +"extendedKeyUsage="+usage+"\nsubjectAltName=IP:127.0.0.1,DNS:localhost,DNS:agentic-indexer\n")
        command(["openssl","x509","-req","-in",str(csr),"-CA",str(ca),"-CAkey",str(ca_key),
                 "-CAcreateserial","-days","1","-extfile",str(ext),"-out",str(cert)])
    # The private parent is 0700; individual read-only mounts must be readable
    # by the image's non-root UID. Never export these ephemeral credentials.
    for file in (ca,root/"node.pem",root/"node-key.pem"):
        file.chmod(0o644)
    for file in (ca_key,root/"admin-key.pem"):
        file.chmod(0o600)
    return ca


def configuration(root,bootstrap_hash):
    path=root/"opensearch.yml"
    path.write_text("""network.host: _site_
node.name: agentic-indexer
cluster.name: agentic-reference-lab
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer
discovery.type: single-node
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.clientauth_mode: OPTIONAL
plugins.security.ssl.http.pemcert_filepath: certs/node.pem
plugins.security.ssl.http.pemkey_filepath: certs/node-key.pem
plugins.security.ssl.http.pemtrustedcas_filepath: certs/ca.pem
plugins.security.ssl.transport.pemcert_filepath: certs/node.pem
plugins.security.ssl.transport.pemkey_filepath: certs/node-key.pem
plugins.security.ssl.transport.pemtrustedcas_filepath: certs/ca.pem
plugins.security.ssl.transport.enforce_hostname_verification: true
plugins.security.authcz.admin_dn: ["CN=agentic-admin"]
plugins.security.nodes_dn: ["CN=agentic-node"]
plugins.security.restapi.roles_enabled: ["all_access", "security_rest_api_access"]
plugins.security.allow_default_init_securityindex: true
""")
    path.chmod(0o644)
    # No default known-password accounts. The lab bootstraps with the private
    # administrative TLS certificate then creates only disposable scoped users.
    users=root/"internal_users.yml"
    # A nonempty internal-user configuration is required by the security
    # plugin. Use an unguessable one-run bootstrap hash, not any vendor default.
    need(re.fullmatch(r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}",bootstrap_hash),"Invalid bootstrap hash")
    users.write_text('_meta:\n  type: "internalusers"\n  config_version: 2\n'
                     +'lab_bootstrap:\n  hash: "'+bootstrap_hash+'"\n  reserved: true\n'
                     +'  backend_roles: ["admin"]\n  description: "Disposable unused bootstrap account"\n')
    users.chmod(0o644)
    return path,users


@contextlib.contextmanager
def running(root):
    ca=certificates(root)
    name="agentic-indexer-"+secrets.token_hex(6)
    network=name+"-net"
    command(["docker","pull","--platform","linux/amd64",IMAGE],timeout=420)
    bootstrap=command(["docker","run","--rm","--network","none",
        "-e","JAVA_HOME=/usr/share/wazuh-indexer/jdk",
        "--entrypoint","/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh",
        IMAGE,"-p",secrets.token_urlsafe(48)+"aA1!"],timeout=30).decode()
    matches=re.findall(r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}",bootstrap)
    need(len(matches)==1,"Expected bootstrap hash")
    config,users=configuration(root,matches[0])
    # Retain the same loopback endpoint across a complete container stop/start.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1",0))
        port=probe.getsockname()[1]
    settings=["docker","run","-d","--name",name,"--hostname","agentic-indexer","--network",network,
              "--publish",f"127.0.0.1:{port}:9200","--memory","4g","--cpus","2",
              "--ulimit","memlock=-1:-1","--ulimit","nofile=65536:65536",
              "-e","OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g"]
    for source,target in ((config,"opensearch.yml"),(users,"opensearch-security/internal_users.yml"),
                          (ca,"certs/ca.pem"),(root/"node.pem","certs/node.pem"),
                          (root/"node-key.pem","certs/node-key.pem")):
        settings.extend(["-v",str(source)+":"+CONFDIR+"/"+target+":ro"])
    try:
        command(["docker","network","create",network])
        command(settings+[IMAGE],timeout=30)
        binding=command(["docker","port",name,"9200/tcp"]).decode().strip()
        need(binding.startswith("127.0.0.1:") and binding.count(":")==1,"Unexpected indexer binding")
        endpoint="https://"+binding
        ctx=ssl.create_default_context(cafile=str(ca))
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(root/"admin.pem"),str(root/"admin-key.pem"))
        opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ctx))
        def admin(method,path,body=None,expected=(200,201)):
            req=Request(endpoint+path,data=canonical(body) if body is not None else None,
                        method=method,headers={"Content-Type":"application/json"})
            try:
                result=opener.open(req,timeout=8)
            except HTTPError as exc:
                result=exc
            with result:
                raw=result.read(262145)
                need(len(raw)<=262144,"Indexer administrative response size")
                if result.code not in expected:
                    # Only fixed endpoint labels and safe error-type tokens;
                    # never log request/response bodies or credentials.
                    code="unknown"
                    try:
                        error=decode(raw).get("error")
                        if isinstance(error,dict):
                            candidate=error.get("type")
                            if isinstance(candidate,str) and re.fullmatch(r"[a-zA-Z0-9_]{1,80}",candidate):
                                code=candidate
                    except (IntakeError,AttributeError):
                        pass
                    raise RuntimeError("Indexer administrative "+method+" "+path+": "+str(result.code)+" "+code)
                return decode(raw)
        def ready():
            deadline=monotonic()+180
            while monotonic()<deadline:
                try:
                    health=admin("GET","/_cluster/health")
                    if health.get("status") in ("yellow","green"):
                        roles=admin("GET","/_plugins/_security/api/roles")
                        if type(roles) is dict and roles:
                            break
                except (RuntimeError,URLError,OSError,IntakeError):
                    pass
                sleep(3)
            else:
                # Diagnostic output is limited to the last fixed-size lines; no
                # credential values or request payloads are printed by the lab.
                raise RuntimeError("Pinned Wazuh Indexer readiness timed out")
        ready()

        def restart(offline):
            started=monotonic()
            command(["docker","stop","--time","20",name],timeout=40)
            need(command(["docker","inspect","-f","{{.State.Running}}",name]).strip()==b"false",
                 "Indexer did not stop")
            offline()
            command(["docker","start",name])
            need(command(["docker","port",name,"9200/tcp"]).decode().strip()==binding,
                 "Indexer endpoint changed")
            ready()
            return monotonic()-started

        yield endpoint,ca,admin,restart
    finally:
        subprocess.run(["docker","rm","-f","-v",name],capture_output=True,timeout=30)
        subprocess.run(["docker","network","rm",network],capture_output=True,timeout=30)


def run(root):
    checks=[]
    def check(name,result):
        need(result,name)
        checks.append(name)
        print("Indexer check passed: "+name,file=sys.stderr,flush=True)
    def rejected(fn):
        try:
            fn()
        except (IntakeError,URLError,OSError):
            return True
        return False
    state=root/"state";state.mkdir(mode=0o700)
    store=Store(state)
    for tenant in ("alpha","beta"):
        rows=[{"service":"agentic-sec-gate","event":"RESULT","id":f"{i:032x}",
               "principal":"svc:synthetic","operation":"invoke","outcome":"DENY",
               "time_unix_nano":"1797868800000000000"} for i in (1,2,3)]
        store.accept(tenant,"workload",canonical({"schema_version":1,"events":rows}))
    with running(root) as (endpoint,ca,admin,restart):
        clients={}
        for tenant in ("alpha","beta"):
            idx=index_name(tenant)
            role="agentic_"+tenant
            username="delivery_"+tenant
            password=secrets.token_urlsafe(32)+"aA1!"
            fields={key:{"type":"keyword"} for key in store.export(tenant)[0]}
            if os.environ.get("PILOT_ALERTS_SHA256"):
                fields["rule"]={"type":"keyword"}
            admin("PUT","/"+idx,{"settings":{"number_of_shards":1,"number_of_replicas":0},
                                "mappings":{"dynamic":"strict","properties":fields}})
            admin("PUT","/_plugins/_security/api/roles/"+role,
                  {"cluster_permissions":["indices:data/write/bulk*"],"index_permissions":[{"index_patterns":[idx],
                   "allowed_actions":["indices:data/write/index*","indices:data/write/bulk*","indices:data/read/get*","indices:data/read/search*"]}],
                   "tenant_permissions":[]})
            admin("PUT","/_plugins/_security/api/internalusers/"+username,{"password":password})
            admin("PUT","/_plugins/_security/api/rolesmapping/"+role,{"users":[username],"backend_roles":[],"hosts":[]})
            path=root/(tenant+"-credential.json")
            with path.open("xb") as f:
                f.write(canonical({"username":username,"password":password}))
            path.chmod(0o600)
            clients[tenant]=Indexer(endpoint,tenant,ca,path)
            print("Indexer configured scoped account: "+tenant,file=sys.stderr,flush=True)
        alpha,beta=clients["alpha"],clients["beta"]
        row=store.export("alpha")[0]
        # Pre-existing matching create simulates a lost ACK after remote commit.
        first=alpha.deliver(row,monotonic()+20)
        check("create_exact_real_indexer",first["id"]==row["id"])
        check("duplicate_create_readback",alpha.deliver(row,monotonic()+20)==first)
        d=IndexDelivery(state)
        a=d.deliver(alpha,"workload",2)
        check("pending_exact_readback",a["status"]=="INDEX_READBACK_VERIFIED" and a["event_count"]==2)
        check("restart_incremental",IndexDelivery(state).deliver(alpha,"workload")["event_count"]==1)
        check("no_duplicate_cursor",d.deliver(alpha,"workload")["status"]=="UP_TO_DATE")
        check("beta_separate_index",d.deliver(beta,"workload")["event_count"]==3)
        # Cross-tenant index is denied by the indexer's own role, not only by the adapter.
        foreign=store.export("beta")[0]
        check("indexer_role_denies_cross_tenant",alpha.request(
              "GET","/"+beta.index+"/_doc/"+foreign["id"],None,monotonic()+20,(403,))[0]==403)
        check("indexer_role_denies_cross_tenant_write",alpha.request(
              "PUT","/"+beta.index+"/_create/"+foreign["id"],canonical(foreign),monotonic()+20,(403,))[0]==403)
        check("indexer_role_denies_delete",alpha.request(
              "DELETE","/"+alpha.index+"/_doc/"+row["id"],None,monotonic()+20,(403,))[0]==403)
        # The index engine internally needs bulk actions; check that the
        # additional transport privilege cannot delete or cross tenant via bulk.
        def bulk_denied(action,raw):
            request=Request(endpoint+"/_bulk",data=raw,method="POST",
                            headers={**alpha._headers,"Content-Type":"application/x-ndjson"})
            try:
                response=alpha._opener.open(request,timeout=8)
            except HTTPError as exc:
                response=exc
            with response:
                body=response.read(65537)
                need(len(body)<=65536,"Bulk response budget")
                if response.code==403:
                    return True
                if response.code!=200:
                    return False
                result=decode(body)
                items=result.get("items")
                return (result.get("errors") is True and type(items) is list and len(items)==1
                        and type(items[0].get(action)) is dict and items[0][action].get("status")==403)
        delete_line=canonical({"delete":{"_index":alpha.index,"_id":row["id"]}})+b"\n"
        check("bulk_delete_denied",bulk_denied("delete",delete_line))
        cross_line=canonical({"create":{"_index":beta.index,"_id":foreign["id"]}})+b"\n"+canonical(foreign)+b"\n"
        check("bulk_cross_tenant_denied",bulk_denied("create",cross_line))
        admin("POST","/"+alpha.index+","+beta.index+"/_refresh")
        for c in (alpha,beta):
            _,result=c.request("GET","/"+c.index+"/_search?size=10",None,monotonic()+20,(200,))
            hits=result["hits"]["hits"]
            check("scoped_search_"+c.tenant,len(hits)==3 and all(
                  x["_source"]["tenant"]==c.tenant and x["_index"]==c.index for x in hits))
        # No trust bypass or credentials in URLs. Use the CA as a wrong client
        # trust anchor by generating a second independent CA from the same helper.
        wrong=root/"wrong";wrong.mkdir(mode=0o700)
        wrong_ca=certificates(wrong)
        forged=Indexer(endpoint,"alpha",wrong_ca,root/"alpha-credential.json")
        try:
            forged.deliver(row,monotonic()+20)
        except URLError as exc:
            check("wrong_ca_rejected",isinstance(exc.reason,ssl.SSLCertVerificationError))
        else:
            raise RuntimeError("Unexpected wrong CA acceptance")
        wrong_credential=root/"invalid-credential.json"
        wrong_credential.write_bytes(canonical({"username":"delivery_alpha","password":secrets.token_urlsafe(32)}))
        wrong_credential.chmod(0o600)
        unauth=Indexer(endpoint,"alpha",ca,wrong_credential)
        request=Request(endpoint+"/"+alpha.index+"/_doc/"+row["id"],headers=unauth._headers)
        try:
            with unauth._opener.open(request,timeout=8):
                raise RuntimeError("Unexpected bad credential acceptance")
        except HTTPError as exc:
            with exc:
                check("wrong_credential_rejected",exc.code==401)
        # A bad credential cannot advance a fresh durable batch. The exact same
        # trust target with a valid credential resumes the original pending batch.
        extra={"service":"agentic-sec-gate","event":"RESULT","id":f"{4:032x}",
               "principal":"svc:synthetic","operation":"invoke","outcome":"DENY",
               "time_unix_nano":"1797868800000000000"}
        store.accept("alpha","workload",canonical({"schema_version":1,"events":[extra]}))
        check("auth_failure_pending",rejected(lambda:d.deliver(unauth,"workload")))
        check("authenticated_recovery",IndexDelivery(state).deliver(alpha,"workload")["event_count"]==1)
        # A different stored document for an actual pending ID must neither be
        # overwritten nor accepted as a receipt. This is a disposable fixture.
        extra["id"]=f"{5:032x}"
        store.accept("alpha","workload",canonical({"schema_version":1,"events":[extra]}))
        latest=store.export("alpha")[-1]
        changed={**latest,"outcome":"ERROR"}
        admin("PUT","/"+alpha.index+"/_create/"+latest["id"],changed)
        check("changed_document_rejected",rejected(lambda:d.deliver(alpha,"workload")))
        db=store.connect()
        try:
            pending=db.execute("SELECT count(*) FROM indexer_deliveries WHERE target=? AND tenant=? AND exporter=? AND receipt_sha256 IS NULL",
                               (alpha.target,"alpha","workload")).fetchone()[0]
        finally:
            db.close()
        _,observed=alpha.request("GET","/"+alpha.index+"/_doc/"+latest["id"],None,monotonic()+20,(200,))
        check("changed_document_pending_preserved",pending==1 and observed["_source"]==changed)

        if os.environ.get("PILOT_ALERTS_SHA256"):
            from integrations.wazuh.relay import deliver_alerts
            from integrations.wazuh.relay import validate
            import hashlib
            expected=os.environ["PILOT_ALERTS_SHA256"]
            batch=Path("pilot-alerts.json")
            need(not batch.is_symlink() and 0<batch.stat().st_size<=16384,"Invalid spool")
            raw=batch.read_bytes()
            need(hashlib.sha256(raw).hexdigest()==expected,"Invalid batch digest")
            alerts=json.loads(raw)
            validate(alerts)
            # Commit one alert before the outage. A replay must not mask lost state.
            first=alerts[0]
            origin=clients[first["tenant"]]
            origin.deliver(first,monotonic()+20)

            def offline():
                try:
                    deliver_alerts(clients,expected)
                except URLError as exc:
                    need(isinstance(exc.reason,ConnectionRefusedError),"Unexpected outage failure")
                else:
                    raise RuntimeError("Stopped indexer accepted an alert")
                check("offline_batch_preserved",batch.read_bytes()==raw)

            elapsed=restart(offline)
            _,prior=origin.request("GET","/"+origin.index+"/_doc/"+first["id"],None,monotonic()+20,(200,))
            check("pre_outage_alert_survived",prior["_version"]==1 and prior["_source"]==first)
            count=deliver_alerts(clients,expected)
            check("indexer_stop_restart_replay",count==len(alerts))
            print("INDEXER_RESTART_READY_SECONDS=%.3f"%elapsed,file=sys.stderr,flush=True)
            check("manager_alerts_readback_replay_and_isolation_"+str(count),count>=3)
    return {"status":"PASSED","scope":"real isolated Wazuh Indexer custom projection indexes; not production or immutable retention",
            "image":IMAGE,"checks":checks,"total":len(checks)}


if __name__=="__main__":
    try:
        with tempfile.TemporaryDirectory(prefix="agentic-indexer-") as work:
            print(json.dumps(run(Path(work)),indent=2))
    except Exception as exc:
        # Error labels from this reference are fixed; HTTP bodies and credentials
        # must not be logged. Emit only exception category.
        print("Indexer lab failed: "+(str(exc) if isinstance(exc,(RuntimeError,IntakeError)) else type(exc).__name__),file=sys.stderr)
        raise SystemExit(1)
