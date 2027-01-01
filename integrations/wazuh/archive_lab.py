"""Disposable TLS S3 Object Lock lab, using checksum-pinned historical MinIO.

No production storage, external-host, supplier signature, or physical WORM claim.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from time import monotonic, sleep, time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from integrations.wazuh.archive_delivery import Archive, ArchiveDelivery, bucket_name, object_key, s3_client, target_preflight, utc
from integrations.wazuh.delivery import digest
from integrations.wazuh.archive_recovery import export_receipt, recover, monitor_retention
from integrations.wazuh.indexer_lab import certificates
from integrations.wazuh.remote_ingest import Store, IntakeError, canonical

SERVER_SHA="7c5bd8512c6e966455b1d198209358b2d191c77a83ab377c4073281065fb855f"
CLIENT_SHA="01f866e9c5f9b87c2b09116fa5d7c06695b106242d829a8bb32990c00312e891"
SERVER_SIG_SHA="d71cf680e1de21ae4a71d8d6ff2c80d6f8b07cbe8a9e00e157ef40be213fd47f"
CLIENT_SIG_SHA="74fa8588655245d60a6d2ee441ff8a5905fc0369922465ebea9469fcd4f02d1f"
HISTORICAL_SIGNING_KEY="RWTx5Zr1tiHQLwG9keckT0c45M3AGeHD6IvimQHpyRywVWGbP1aVSGav"
SIGNATURE_TOOL="aead.dev/minisign/cmd/minisign@v0.2.1"
CHECKS=(
    "historical_minio_signature_verified", "historical_mc_signature_verified",
    "cross_artifact_signature_denied", "tls_verified", "object_lock_versioning", "real_compliance_version", "lost_ack_recovered",
    "restart_incremental", "cursor_up_to_date", "tenant_bucket_separation",
    "writer_cross_tenant_read_denied", "writer_cross_tenant_write_denied",
    "writer_delete_denied", "root_protected_version_delete_denied", "root_retention_reduction_denied",
    "latest_masked_exact_version_reverified", "wrong_credentials_pending_preserved",
    "authenticated_recovery", "unexpected_existing_object_denied", "wrong_ca_denied",
    "detached_receipt_verified", "reader_cross_tenant_denied", "reader_write_delete_denied",
    "detached_readonly_monitor", "detached_receipt_pin_denied", "detached_restore_without_intake",
    "detached_recovery_conflict_denied", "detached_retention_threshold_denied",
    "live_retention_signal_ok", "live_retention_signal_low",
    "independent_process_restore","low_retention_forwarded","unverified_forwarded",
    "missing_collector_detected","profile_collision_blocked","extended_exact_version_reused",
)


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]


def events(start,count):
    return canonical({"schema_version":1,"events":[
        {"service":"agentic-sec-gate","event":"RESULT","id":f"{i:032x}","principal":"synthetic-agent",
         "operation":"invoke","outcome":"DENY","time_unix_nano":"1700000000000000000"}
        for i in range(start,start+count)]})


@contextmanager
def running(root, server, mc):
    ca=certificates(root)
    certdir=root/"certs";certdir.mkdir(mode=0o700)
    shutil.copyfile(root/"node.pem",certdir/"public.crt")
    shutil.copyfile(root/"node-key.pem",certdir/"private.key")
    (certdir/"private.key").chmod(0o600)
    data=root/"data";data.mkdir(mode=0o700)
    p,console=port(),port()
    while console==p: console=port()
    endpoint=f"https://127.0.0.1:{p}"
    root_auth={"access_key":"lab"+secrets.token_hex(12),"secret_key":secrets.token_hex(32)}
    env={**os.environ,"MINIO_ROOT_USER":root_auth["access_key"],"MINIO_ROOT_PASSWORD":root_auth["secret_key"],
         "MINIO_BROWSER":"off","MINIO_UPDATE":"off"}
    config=root/"mc"; (config/"certs"/"CAs").mkdir(parents=True,mode=0o700)
    shutil.copyfile(ca,config/"certs"/"CAs"/"ca.crt")
    mc_env={**os.environ,"MC_HOST_lab":endpoint.replace("https://","https://"+root_auth["access_key"]+":"+root_auth["secret_key"]+"@")}
    def admin(*args):
        result=subprocess.run([str(mc),"--config-dir",str(config),"--disable-pager",*args],
                              env=mc_env,capture_output=True,timeout=30)
        need(result.returncode==0,"Object store policy provisioning failed: "+"/".join(args[:3]))
    proc=subprocess.Popen([str(server),"server","--address",f"127.0.0.1:{p}","--console-address",
                           f"127.0.0.1:{console}","--certs-dir",str(certdir),str(data)],
                          env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        client=s3_client(endpoint,ca,root_auth)
        deadline=monotonic()+60
        while True:
            need(proc.poll() is None and monotonic()<deadline,"TLS object store readiness failed")
            try:
                client.list_buckets()
                break
            except Exception:
                sleep(1)
        yield endpoint,ca,client,admin
    finally:
        proc.terminate()
        try: proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait(timeout=10)


def identity(root,admin,tenant,role,actions):
    bucket=bucket_name(tenant)
    auth={"access_key":role+secrets.token_hex(8),"secret_key":secrets.token_hex(32)}
    policy="archive-"+tenant+"-"+role
    resource="arn:aws:s3:::"+bucket
    doc={"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":["s3:GetBucketVersioning","s3:GetBucketObjectLockConfiguration"],"Resource":[resource]},
        {"Effect":"Allow","Action":actions,"Resource":[resource+"/exporters/*"]}]}
    policy_path=root/(policy+".json");policy_path.write_bytes(canonical(doc))
    admin("admin","user","add","lab",auth["access_key"],auth["secret_key"])
    admin("admin","policy","create","lab",policy,str(policy_path))
    admin("admin","policy","attach","lab",policy,"--user",auth["access_key"])
    path=root/(tenant+"-"+role+".json");path.write_bytes(canonical(auth));path.chmod(0o600)
    return path


def credential(root,admin,client,tenant):
    bucket=bucket_name(tenant)
    client.create_bucket(Bucket=bucket,ObjectLockEnabledForBucket=True)
    client.put_object_lock_configuration(Bucket=bucket,ObjectLockConfiguration={
        "ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":1}}})
    return identity(root,admin,tenant,"writer",["s3:PutObject","s3:GetObject","s3:GetObjectVersion",
                                               "s3:GetObjectRetention","s3:PutObjectRetention"])


def denied(call, codes=(403,), error_codes=None):
    from botocore.exceptions import ClientError
    try: call()
    except ClientError as exc:
        status=exc.response.get("ResponseMetadata",{}).get("HTTPStatusCode")
        code=exc.response.get("Error",{}).get("Code")
        accepted=status in codes and (error_codes is None or code in error_codes)
        if not accepted:
            # Only bounded standard error identifiers, never the remote message.
            safe=code if isinstance(code,str) and code.isascii() and code.isalnum() and len(code)<64 else "other"
            print(f"Unexpected S3 refusal status={status} code={safe}",file=sys.stderr)
        return accepted
    return False


def rejected(call):
    try: call()
    except IntakeError: return True
    return False


def run(root, server, mc, checks):
    def check(name, condition):
        need(condition,name)
        checks.append(name)
    with running(root,server,mc) as (endpoint,ca,admin,provision):
        check("tls_verified",True)
        ap=credential(root,provision,admin,"alpha");bp=credential(root,provision,admin,"beta")
        a=Archive(endpoint,"alpha",ca,ap,1);b=Archive(endpoint,"beta",ca,bp,1)
        a.check_bucket(); b.check_bucket()
        check("object_lock_versioning",True)
        state=root/"state";state.mkdir(mode=0o700)
        store=Store(state);store.accept("alpha","worker",events(1,3));store.accept("beta","worker",events(1,2))
        ledger=ArchiveDelivery(state)
        real_put=a.put
        def lost(key,raw,until):
            real_put(key,raw,until)
            raise IntakeError("Synthetic ACK lost after exact remote write")
        a.put=lost
        need(rejected(lambda:ledger.deliver(a,"worker",2)),"Lost ACK injection")
        a.put=real_put
        first=ArchiveDelivery(state).deliver(a,"worker",1)
        key=object_key("worker",first["batch_id"]); version=first["version_id"]
        args={"Bucket":a.bucket,"Key":key,"VersionId":version}
        retention=admin.get_object_retention(**args)["Retention"]
        check("real_compliance_version",first["status"]=="WORM_VERSION_VERIFIED" and
              retention["Mode"]=="COMPLIANCE" and retention["RetainUntilDate"].timestamp()>=time()+86300)
        check("lost_ack_recovered",first["event_count"]==2)
        check("restart_incremental",ArchiveDelivery(state).deliver(a,"worker")["event_count"]==1)
        check("cursor_up_to_date",ledger.deliver(a,"worker")["status"]=="UP_TO_DATE")
        beta=ledger.deliver(b,"worker")
        check("tenant_bucket_separation",beta["event_count"]==2 and beta["bucket"]!=a.bucket)
        check("writer_cross_tenant_read_denied",denied(lambda:b.client.get_object(**args)))
        check("writer_cross_tenant_write_denied",denied(lambda:b.client.put_object(Bucket=a.bucket,Key=key,Body=b"no")))
        check("writer_delete_denied",denied(lambda:a.client.delete_object(**args)))
        check("root_protected_version_delete_denied",denied(lambda:admin.delete_object(**args),
              (400,403),("AccessDenied","InvalidRequest","ObjectLocked")) and
              ledger.verify(a,"worker",first["batch_id"])["version_id"]==version)
        check("root_retention_reduction_denied",denied(lambda:admin.put_object_retention(**args,
              Retention={"Mode":"COMPLIANCE","RetainUntilDate":utc(int(time())+3600)}),(400,403),("AccessDenied","InvalidRequest","ObjectLocked"))
              and ledger.verify(a,"worker",first["batch_id"])["retain_until"]>=first["retain_until"])
        marker=admin.delete_object(Bucket=a.bucket,Key=key)
        check("latest_masked_exact_version_reverified",marker.get("DeleteMarker") is True and
              ledger.verify(a,"worker",first["batch_id"])["version_id"]==version)
        store.accept("alpha","worker",events(4,1))
        bad=root/"bad.json";bad.write_bytes(canonical({"access_key":"bad"+secrets.token_hex(8),"secret_key":secrets.token_hex(32)}));bad.chmod(0o600)
        unauthorized=Archive(endpoint,"alpha",ca,bad,1)
        check("wrong_credentials_pending_preserved",denied(lambda:ledger.deliver(unauthorized,"worker"),(403,)))
        check("authenticated_recovery",ledger.deliver(a,"worker")["event_count"]==1)
        store.accept("alpha","worker",events(5,1))
        # Persist pending before remote call, then independently pre-create wrong bytes.
        def conflict(k,raw,until):
            admin.put_object(Bucket=a.bucket,Key=k,Body=b"unexpected existing bytes")
            return real_put(k,raw,until)
        a.put=conflict
        check("unexpected_existing_object_denied",rejected(lambda:ledger.deliver(a,"worker")))
        from botocore.exceptions import SSLError
        wrong=root/"wrong";wrong.mkdir(mode=0o700)
        other=certificates(wrong)
        try:
            Archive(endpoint,"alpha",other,ap,1).check_bucket()
        except SSLError:
            check("wrong_ca_denied",True)
        else:
            check("wrong_ca_denied",False)
        read_path=identity(root,provision,"alpha","reader",["s3:GetObjectVersion","s3:GetObjectRetention"])
        reader=Archive(endpoint,"alpha",ca,read_path,1)
        receipts=root/"receipts";receipts.mkdir(mode=0o700)
        recovered=root/"recovered";recovered.mkdir(mode=0o700)
        receipt=export_receipt(ledger,reader,"worker",first["batch_id"],receipts)
        path=receipts/receipt["filename"];pin=receipt["receipt_file_sha256"]
        check("detached_receipt_verified",receipt["status"]=="WORM_RECEIPT_EXPORTED" and
              digest(path.read_bytes())==pin and receipt==export_receipt(ledger,reader,"worker",first["batch_id"],receipts))
        beta_args={"Bucket":b.bucket,"Key":object_key("worker",beta["batch_id"]),"VersionId":beta["version_id"]}
        check("reader_cross_tenant_denied",denied(lambda:reader.client.get_object(**beta_args)))
        check("reader_write_delete_denied",denied(lambda:reader.client.put_object(Bucket=a.bucket,Key=key,Body=b"no"))
              and denied(lambda:reader.client.delete_object(**args)))
        expected=b"".join(canonical(row)+b"\n" for row in store.export("alpha")[:first["event_count"]])
        # Simulate loss of access to the original intake and ledger. The
        # detached receipt and its separately retained pin remain available.
        state.rename(root/"unavailable-intake")
        monitor=recover(reader,"worker",path,pin)
        check("detached_readonly_monitor",not state.exists() and monitor["status"]=="WORM_PROJECTION_VERIFIED"
              and monitor["retention_remaining_seconds"]>0 and not list(recovered.iterdir()))
        check("detached_receipt_pin_denied",rejected(lambda:recover(reader,"worker",path,"0"*64,recovered))
              and not list(recovered.iterdir()))
        result=recover(reader,"worker",path,pin,recovered)
        projection=recovered/result["filename"]
        check("detached_restore_without_intake",not state.exists() and result["status"]=="WORM_PROJECTION_RECOVERED"
              and projection.read_bytes()==expected and digest(expected)==first["sha256"]
              and result["filename"]==recover(reader,"worker",path,pin,recovered)["filename"])
        projection.write_bytes(b"unexpected")
        check("detached_recovery_conflict_denied",rejected(lambda:recover(reader,"worker",path,pin,recovered))
              and projection.read_bytes()==b"unexpected")
        check("detached_retention_threshold_denied",rejected(lambda:recover(reader,"worker",path,pin,
              min_remaining_seconds=86401)) and projection.read_bytes()==b"unexpected")

        code,signal=monitor_retention(reader,"worker",path,pin,60)
        check("live_retention_signal_ok",code==0 and signal["status"]=="WORM_RETENTION_OK")
        code,signal=monitor_retention(reader,"worker",path,pin,86401)
        check("live_retention_signal_low",code==3 and signal["status"]=="WORM_RETENTION_LOW"
              and signal["remaining_seconds"]<86401 and projection.read_bytes()==b"unexpected")

        # A fresh interpreter gets the reader configuration, no intake path or writer credentials.
        clean=root/"isolated";clean.mkdir(mode=0o700)
        out=clean/"output";out.mkdir(mode=0o700)
        def invoke(command,*extra,pinned=pin):
            return subprocess.run([sys.executable,"-B","-m","integrations.wazuh.archive_recovery",command,
                "--tenant","alpha","--exporter","worker","--days","1","--endpoint",endpoint,
                "--ca",str(ca),"--credential-file",str(read_path),"--receipt",str(path),
                "--receipt-sha256",pinned,*extra],cwd=clean,timeout=40,capture_output=True,
                env={"PYTHONPATH":str(ROOT),"HOME":str(clean),"AWS_EC2_METADATA_DISABLED":"true"})
        child=invoke("recover","--output",str(out))
        check("independent_process_restore",child.returncode==0 and
              (out/result["filename"]).read_bytes()==expected and not state.exists())
        address=str(clean/"alerts.sock")
        params=["monitor-retention","--min-remaining-seconds","86401","--alert-socket",address]
        with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as collector:
            collector.bind(address)
            collector.settimeout(3)
            for name,expected_code,status,token in [
                ("low_retention_forwarded",3,"WORM_RETENTION_LOW",pin),
                ("unverified_forwarded",2,"WORM_RETENTION_UNVERIFIED","0"*64)]:
                child=invoke(*params,pinned=token)
                check(name,child.returncode==expected_code and
                      json.loads(collector.recv(1024))==json.loads(child.stdout) and
                      json.loads(child.stdout)["status"]==status)
        child=invoke(*params,pinned="0"*64)
        check("missing_collector_detected",child.returncode==4 and json.loads(child.stdout)["forwarding"]=="FAILED")

        # Synthetic administrator extension only. Never alter production retention here.
        state2=root/"migration";state2.mkdir(mode=0o700)
        source=Store(state2)
        source.accept("beta","migration",events(1,2))
        ledger2=ArchiveDelivery(state2)
        original=ledger2.deliver(b,"migration",2)
        source.accept("beta","migration",events(3,1))
        longer=Archive(endpoint,"beta",ca,bp,2)
        check("profile_collision_blocked",rejected(lambda:ledger2.deliver(longer,"migration",2))
              and rejected(lambda:ledger2.deliver(longer,"migration",1)))
        item={"Bucket":b.bucket,"Key":object_key("migration",original["batch_id"]),"VersionId":original["version_id"]}
        admin.put_object_retention(**item,Retention={"Mode":"COMPLIANCE","RetainUntilDate":utc(int(time())+172850)})
        resumed=ledger2.deliver(longer,"migration",1)
        check("extended_exact_version_reused",resumed["version_id"]==original["version_id"]
              and resumed["event_count"]==2 and resumed["batch_id"]==original["batch_id"]
              and ledger2.verify(b,"migration",original["batch_id"])["version_id"]==original["version_id"]
              and ledger2.deliver(longer,"migration",1)["event_count"]==1)


def aws_profile_sdk_contract():
    """Exercise the pinned SDK's request shapes offline; never connect to AWS."""
    from io import BytesIO
    from botocore.stub import Stubber
    from botocore.response import StreamingBody
    import base64
    import hashlib

    account="123456789012"
    region="sa-east-1"
    endpoint="https://s3.sa-east-1.amazonaws.com:443"
    with tempfile.TemporaryDirectory(prefix="agentic-aws-contract-") as tmp:
        root=Path(tmp)
        ca=root/"ca.pem"; ca.write_bytes(b"offline test only")
        auth=root/"session.json"
        auth.write_bytes(canonical({"access_key":"synthetic-access","secret_key":"synthetic-secret",
                                    "session_token":"synthetic-token"}))
        auth.chmod(0o600)
        profile=Archive(endpoint,"alpha",ca,auth,1,aws_region=region,aws_account=account)
        need(profile.client.meta.region_name==region and profile.client.meta.endpoint_url==endpoint,
             "Native AWS SDK endpoint/region mismatch")
        credentials=profile.client._request_signer._credentials.get_frozen_credentials()
        need(credentials.token=="synthetic-token","Native AWS temporary credential missing")
        bucket={"Bucket":profile.bucket,"ExpectedBucketOwner":account}
        key="exporters/synthetic/batch.json"
        raw=b'{"synthetic":true}'
        until=int(time())+3600
        version={**bucket,"Key":key,"VersionId":"v1"}
        request={**bucket,"Key":key,"Body":raw,"ContentType":"application/json",
                 "ContentMD5":base64.b64encode(hashlib.md5(raw,usedforsecurity=False).digest()).decode("ascii"),
                 "Metadata":{"sha256":digest(raw)},"IfNoneMatch":"*",
                 "ObjectLockMode":"COMPLIANCE","ObjectLockRetainUntilDate":utc(until)}
        def bucket_checks(stub):
            stub.add_response("get_bucket_location",{"LocationConstraint":region},bucket)
            stub.add_response("get_bucket_versioning",{"Status":"Enabled"},bucket)
            stub.add_response("get_object_lock_configuration",
                              {"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}},bucket)
        def verified_read(stub):
            bucket_checks(stub)
            stub.add_response("get_object",{"VersionId":"v1","ContentLength":len(raw),
                "Body":StreamingBody(BytesIO(raw),len(raw)),"Metadata":{"sha256":digest(raw)}},version)
            stub.add_response("get_object_retention",{"Retention":{"Mode":"COMPLIANCE",
                "RetainUntilDate":utc(until)}},version)
        # Use the actual pinned botocore schema, including every owner pin,
        # conditional create, exact version and ambiguous retry HEAD.
        with Stubber(profile.client) as stub:
            bucket_checks(stub)
            report=target_preflight(profile,"worker")
            need(report["status"]=="ARCHIVE_TARGET_METADATA_VERIFIED" and not report["write_authorization_verified"],
                 "AWS read-only metadata preflight contract")
            bucket_checks(stub)
            stub.add_response("put_object",{"VersionId":"v1"},request)
            verified_read(stub)
            need(profile.put(key,raw,until)["version_id"]=="v1","AWS create/read-back contract")
            bucket_checks(stub)
            stub.add_client_error("put_object",service_error_code="PreconditionFailed",
                                  http_status_code=412,expected_params=request)
            stub.add_response("head_object",{"VersionId":"v1"},{**bucket,"Key":key})
            verified_read(stub)
            need(profile.put(key,raw,until)["version_id"]=="v1","AWS lost-ACK contract")
            stub.assert_no_pending_responses()
    print("AWS regional STS/expected-owner SDK contract verified offline (no AWS calls).",file=sys.stderr)


def signature_valid(tool, binary, signature):
    """Use the exact Minisign format and historical key in the supplier Dockerfile."""
    result=subprocess.run([str(tool),"-Vqm",str(binary),"-x",str(signature),
                           "-P",HISTORICAL_SIGNING_KEY],capture_output=True,timeout=30)
    return result.returncode==0


def restore_alert_batch(root, server, mc, expected):
    """Synthetic relay only. Restore via tenant readers after removing the input."""
    from integrations.wazuh.relay import validate
    path=Path("pilot-alerts.json")
    need(not path.is_symlink() and 0<path.stat().st_size<=16384,"Invalid alert spool")
    with running(root,server,mc) as (endpoint,ca,admin,provision):
        readers={}
        receipts={}
        rows=json.loads(path.read_bytes())
        validate(rows)
        need(digest(path.read_bytes())==expected,"Unexpected manager digest")
        until=int(time())+86300
        for tenant in ("alpha","beta"):
            writer=Archive(endpoint,tenant,ca,credential(root,provision,admin,tenant),1)
            rp=identity(root,provision,tenant,"reader",["s3:GetObjectVersion","s3:GetObjectRetention"])
            readers[tenant]=Archive(endpoint,tenant,ca,rp,1)
            shard=json.dumps([[i,r] for i,r in enumerate(rows) if r["tenant"]==tenant],
                             sort_keys=True).encode()
            pin=digest(shard)
            key=object_key("wazuh",pin)
            receipt=writer.put(key,shard,until)
            receipts[tenant]=(key,pin,receipt["version_id"])
        del rows,shard,writer
        path.unlink()
        recovered={}
        for tenant,(key,pin,version) in receipts.items():
            other=readers["beta" if tenant=="alpha" else "alpha"]
            need(denied(lambda:other.client.get_object(Bucket=readers[tenant].bucket,
                        Key=key,VersionId=version)),"Reader crossed tenant boundary")
            raw,lock=readers[tenant].fetch_version(key,pin,until,version)
            need(lock["retain_until"]-time()>82800,"Insufficient remaining retention")
            for i,row in json.loads(raw):
                need(type(i) is int and i not in recovered and row["tenant"]==tenant,
                     "Invalid restored tenant or position")
                recovered[i]=row
        restored=[recovered[i] for i in range(len(recovered))]
        validate(restored)
        payload=json.dumps(restored,sort_keys=True).encode()
        need(digest(payload)==expected,"Restored batch mismatch")
        with path.open("xb") as out:
            out.write(payload)
        return len(restored)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server",type=Path,required=True);parser.add_argument("--mc",type=Path,required=True)
    parser.add_argument("--minisign",type=Path,required=True)
    parser.add_argument("--server-signature",type=Path,required=True)
    parser.add_argument("--mc-signature",type=Path,required=True)
    a=parser.parse_args();checks=[]
    report={"server_sha256":SERVER_SHA,"client_sha256":CLIENT_SHA,"scope":"historical-disposable-single-host",
            "server_signature_sha256":SERVER_SIG_SHA,"client_signature_sha256":CLIENT_SIG_SHA,
            "historical_signing_key":HISTORICAL_SIGNING_KEY,"signature_tool":SIGNATURE_TOOL,
            "status":"FAILED","checks":checks}
    try:
        for path,expected in ((a.server,SERVER_SHA),(a.mc,CLIENT_SHA),
                              (a.server_signature,SERVER_SIG_SHA),(a.mc_signature,CLIENT_SIG_SHA)):
            need(digest(path.read_bytes())==expected,"Artifact digest mismatch")
        tool=a.minisign.resolve()
        for name,binary,sig in (("historical_minio_signature_verified",a.server,a.server_signature),
                                ("historical_mc_signature_verified",a.mc,a.mc_signature)):
            need(signature_valid(tool,binary.resolve(),sig.resolve()),name)
            checks.append(name)
        need(not signature_valid(tool,a.server.resolve(),a.mc_signature.resolve()),
             "cross_artifact_signature_denied")
        checks.append("cross_artifact_signature_denied")
        aws_profile_sdk_contract()
        with tempfile.TemporaryDirectory(prefix="agentic-worm-") as tmp:
            run(Path(tmp),a.server.resolve(),a.mc.resolve(),checks)
        need(tuple(checks)==CHECKS,"Missing archive scenarios")
        if "PILOT_ALERTS_SHA256" in os.environ:
            with tempfile.TemporaryDirectory(prefix="agentic-alert-restore-") as tmp:
                report["restored_manager_alerts"]=restore_alert_batch(
                    Path(tmp),a.server.resolve(),a.mc.resolve(),os.environ["PILOT_ALERTS_SHA256"])
        report["status"]="PASSED"
    except Exception as exc:
        # Only a controlled stage/type is printed, not remote response bodies or credentials.
        stage=CHECKS[len(checks)] if len(checks)<len(CHECKS) else "finalize"
        print("Archive lab failed at "+stage+" after "+str(len(checks))+" checks: "+type(exc).__name__,file=sys.stderr)
    report["total"]=len(checks)
    print(json.dumps(report,sort_keys=True))
    return 0 if report["status"]=="PASSED" else 1


if __name__=="__main__":
    raise SystemExit(main())
