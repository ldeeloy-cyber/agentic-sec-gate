"""Bounded, one-bucket AWS lab. No credentials or identifiers are logged."""
import argparse
import hashlib
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from botocore.config import Config
from botocore.exceptions import ClientError
from botocore.session import Session

from admin import aws_trial_preflight as pre
from integrations.wazuh.archive_delivery import Archive, ArchiveDelivery, bucket_name, object_key
from integrations.wazuh.archive_recovery import export_receipt, recover
from integrations.wazuh.delivery import manifest, digest
from integrations.wazuh.remote_ingest import canonical

REGION = "us-east-2"
TENANT, EXPORTER = "aws-pilot-20261229", "synthetic-worm"
ROLES = {"provision":"AgenticSecGateWormProvision", "write":"AgenticSecGateWormWriter",
         "verify":"AgenticSecGateWormVerifier", "cleanup":"AgenticSecGateWormCleanup"}
TAG = {"Key":"AgenticSecGatePilot", "Value":"worm-20261229"}
CONTROL = "pilot-control/one.json"
CA = "/etc/ssl/certs/ca-certificates.crt"
# ATS WebPKI root SPKI hashes, verified against the official ATS repository.
# The project adapter intentionally limits its explicit CA file to 128 KiB;
# use a bounded subset of OS-distributed AWS roots, not a disabled TLS check.
AWS_ROOTS = (
    ("Amazon_Root_CA_1.crt", "fbe3018031f9586bcbf41727e417b7d1c45c2f47f93be372a17b96b50757d5a2"),
    ("Amazon_Root_CA_2.crt", "7f4296fc5b6a4e3b35d3c369623e364ab1af381d8fa7121533c9d6c633ea2461"),
    ("Amazon_Root_CA_3.crt", "36abc32656acfc645c61b71613c4bf21c787f5cabbee48348d58597803d7abc9"),
    ("Amazon_Root_CA_4.crt", "f7ecded5c66047d28ed6466b543c40e0743abe81d109254dcf845d4c2c7853c5"),
    ("Starfield_Services_Root_Certificate_Authority_-_G2.crt", "2b071c59a0a0ae76b0eadb2bad23bad4580b69c3601b630c2eaf0613afa83f92"),
)
CHECKPOINT = "initialization"

def checkpoint(label):
    global CHECKPOINT
    CHECKPOINT = label
    print("WORM checkpoint:", label, flush=True)

def aws_ca_bundle(path):
    root=Path("/usr/share/ca-certificates/mozilla")
    certs=[]
    for name, expected in AWS_ROOTS:
        p=root/name
        require(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<8192)
        raw=p.read_bytes()
        pub=subprocess.run(["openssl","x509","-pubkey","-noout"],input=raw,capture_output=True,check=True,timeout=5).stdout
        der=subprocess.run(["openssl","pkey","-pubin","-outform","DER"],input=pub,capture_output=True,check=True,timeout=5).stdout
        require(hashlib.sha256(der).hexdigest()==expected)
        certs.append(raw.rstrip()+b"\n")
    bundle=b"".join(certs)
    require(0<len(bundle)<=131072)
    with path.open("xb") as stream:
        stream.write(bundle)
    return path

PUBLIC = dict(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)
CONFIG = Config(signature_version="s3v4", s3={"addressing_style":"path"}, connect_timeout=5,
                read_timeout=10, proxies={}, retries={"total_max_attempts":1,"mode":"standard"})

def require(test):
    if not test:
        raise ValueError("bounded pilot condition failed")

def fixture():
    event = dict(service="agentic-sec-gate", event="RESULT", id=digest(b"synthetic-event"),
                 principal=digest(b"synthetic-principal"), tenant=TENANT, exporter=EXPORTER,
                 operation="invoke", outcome="DENY", time_unix_nano="1798545600000000000")
    batch, _ = manifest(TENANT, EXPORTER, [(1, event["id"], canonical(event))])
    raw = canonical({"manifest":batch,"events":[event]})
    require(len(raw) + 2 <= 65536)
    return event, batch, raw, object_key(EXPORTER,batch["batch_id"])

def plan(phase, account):
    from admin.aws_trial_preflight import IDENTITY_QUERY, PLAN_QUERY
    role = ROLES[phase]
    expected = "arn:aws:sts::"+account+":assumed-role/"+role+"/worm-"+os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"]+"-"+phase
    require(pre.cli("us-east-1","sts","get-caller-identity",IDENTITY_QUERY)=={"arn":expected})
    now=datetime.now(timezone.utc)
    meta=pre.plan_state(pre.cli("us-east-1","freetier","get-account-plan-state",PLAN_QUERY),now)
    require(meta["free_active_with_positive_credits"] and meta["credits_usd"] >= 10)
    require(pre.parse_date(meta["expires_utc"]) >= now+timedelta(hours=72 if phase!="cleanup" else 1))
    if phase!="cleanup":
        require(now < datetime(2026,12,31,tzinfo=timezone.utc))
    return now

def client():
    return Session().create_client("s3",region_name=REGION,endpoint_url="https://s3."+REGION+".amazonaws.com",
                                   verify=CA,config=CONFIG)

def args(account):
    return {"Bucket":bucket_name(TENANT,account),"ExpectedBucketOwner":account}

def tls_policy(bucket):
    arn="arn:aws:s3:::"+bucket
    return {"Version":"2012-10-17","Statement":[{"Sid":"DenyPlaintext","Effect":"Deny","Principal":"*",
            "Action":"s3:*","Resource":[arn,arn+"/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}

def check_bucket(s, a):
    require(s.get_bucket_location(**a)["LocationConstraint"]==REGION)
    require(s.get_bucket_versioning(**a)["Status"]=="Enabled")
    lock=s.get_object_lock_configuration(**a)["ObjectLockConfiguration"]
    require(lock.get("ObjectLockEnabled")=="Enabled" and not lock.get("Rule"))
    require(s.get_public_access_block(**a)["PublicAccessBlockConfiguration"]==PUBLIC)
    rules=s.get_bucket_encryption(**a)["ServerSideEncryptionConfiguration"]["Rules"]
    require(len(rules)==1 and rules[0]["ApplyServerSideEncryptionByDefault"]=={"SSEAlgorithm":"AES256"})
    require(s.get_bucket_ownership_controls(**a)["OwnershipControls"]["Rules"]==[{"ObjectOwnership":"BucketOwnerEnforced"}])
    require(s.get_bucket_tagging(**a)["TagSet"]==[TAG])
    require(json.loads(s.get_bucket_policy(**a)["Policy"])==tls_policy(a["Bucket"]))

def inventory(s,a,key):
    result=s.list_object_versions(**a,MaxKeys=10)
    require(not result.get("IsTruncated") and not result.get("DeleteMarkers"))
    versions=result.get("Versions",[])
    require(len(versions)<=2 and {v["Key"] for v in versions} <= {key, CONTROL}
            and len({v["Key"] for v in versions})==len(versions)
            and sum(v["Size"] for v in versions)<=65536
            and all(v.get("VersionId") not in (None,"null") for v in versions))
    return {v["Key"]:v["VersionId"] for v in versions}

def provision(s,a,key):
    # In Ohio a pre-existing bucket fails CreateBucket; do not adopt it.
    s.create_bucket(Bucket=a["Bucket"],CreateBucketConfiguration={"LocationConstraint":REGION},
                    ObjectLockEnabledForBucket=True)
    s.put_bucket_tagging(**a,Tagging={"TagSet":[TAG]})
    s.put_public_access_block(**a,PublicAccessBlockConfiguration=PUBLIC)
    s.put_bucket_encryption(**a,ServerSideEncryptionConfiguration={"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]})
    s.put_bucket_policy(**a,Policy=json.dumps(tls_policy(a["Bucket"]),separators=(",",":")))
    check_bucket(s,a)
    require(not inventory(s,a,key))
    print("WORM bucket: owned, private, TLS-only, SSE-S3, versioned, Object Lock enabled; empty.")

def archive(account, role, ca):
    return Archive("https://s3."+REGION+".amazonaws.com:443",TENANT,ca,None,days=1,
                   aws_region=REGION,aws_account=account,aws_session_role=role)

def write(s,a,account,event,batch,raw,key):
    checkpoint("writer-bucket-configuration")
    check_bucket(s,a)
    checkpoint("writer-empty-inventory")
    existing=inventory(s,a,key)
    print("Known version count before writing:",len(existing),flush=True)
    require(not existing)
    with TemporaryDirectory() as td:
        root=Path(td); state=root/"state"; state.mkdir(mode=0o700); receipts=root/"receipts"; receipts.mkdir(mode=0o700)
        checkpoint("writer-local-ledger")
        ledger=ArchiveDelivery(state)
        with ledger.store.connect() as db:
            db.execute("INSERT INTO records(tenant,exporter,seq,event_id,body) VALUES (?,?,?,?,?)",
                       (TENANT,EXPORTER,1,event["id"],canonical(event)))
        checkpoint("writer-bounded-trust-store")
        ca=aws_ca_bundle(root/"aws-roots.pem")
        checkpoint("writer-native-role-authentication")
        c=archive(account,ROLES["write"],ca)
        checkpoint("writer-native-delivery")
        observed=ledger.deliver(c,EXPORTER)
        require(observed["status"]=="WORM_VERSION_VERIFIED" and observed["object_sha256"]==digest(raw))
        checkpoint("writer-detached-recovery")
        result=export_receipt(ledger,c,EXPORTER,batch["batch_id"],receipts)
        detached=recover(c,EXPORTER,receipts/result["filename"],result["receipt_file_sha256"],min_remaining_seconds=84600)
        require(detached["status"]=="WORM_PROJECTION_VERIFIED" and detached["event_count"]==1)
        deadline=datetime.fromtimestamp(observed["retain_until"],timezone.utc)
        require(datetime.now(timezone.utc)+timedelta(hours=23,minutes=30)<deadline<=datetime.now(timezone.utc)+timedelta(hours=24))
        print("Native adapter: one exact version, checksum, receipt and detached recovery verified; retain-until UTC:",deadline.isoformat())
    checkpoint("writer-unretained-control")
    control=s.put_object(**a,Key=CONTROL,Body=b"{}",ContentType="application/json",IfNoneMatch="*",ServerSideEncryption="AES256")
    require(control.get("VersionId") and control["VersionId"]!="null")
    require(set(inventory(s,a,key))=={key,CONTROL})
    print("Unretained synthetic deletion control created.")

def denied(operation):
    try:
        operation()
    except ClientError as e:
        require(e.response.get("ResponseMetadata",{}).get("HTTPStatusCode")==403
                and e.response.get("Error",{}).get("Code") in ("AccessDenied","AccessDeniedException"))
    else:
        raise ValueError("lock mutation unexpectedly succeeded")

def verify(s,a,account,raw,key):
    checkpoint("verifier-bucket-configuration")
    check_bucket(s,a)
    versions=inventory(s,a,key)
    require(set(versions)=={key,CONTROL})
    target={**a,"Key":key,"VersionId":versions[key]}
    retention=s.get_object_retention(**target)["Retention"]
    expiry=retention["RetainUntilDate"]
    require(retention["Mode"]=="COMPLIANCE" and expiry>datetime.now(timezone.utc)+timedelta(hours=23))
    with TemporaryDirectory() as td:
        checkpoint("verifier-bounded-trust-store")
        ca=aws_ca_bundle(Path(td)/"aws-roots.pem")
        checkpoint("verifier-native-role-authentication")
        c=archive(account,ROLES["verify"],ca)
        checkpoint("verifier-exact-version-readback")
        observed,receipt=c.fetch_version(key,digest(raw),int(expiry.timestamp()),versions[key])
        require(observed==raw)
        checkpoint("verifier-positive-deletion-control")
        s.delete_object(**a,Key=CONTROL,VersionId=versions[CONTROL])
        require(inventory(s,a,key)=={key:versions[key]})
        checkpoint("verifier-locked-delete-denial")
        denied(lambda:s.delete_object(**target))
        checkpoint("verifier-retention-shortening-denial")
        denied(lambda:s.put_object_retention(**target,Retention={"Mode":"COMPLIANCE",
                                                                "RetainUntilDate":expiry-timedelta(hours=1)}))
        require(s.get_object_retention(**target)["Retention"]==retention)
        checkpoint("verifier-final-exact-version")
        require(c.fetch_version(key,digest(raw),int(expiry.timestamp()),versions[key])[0]==raw)
        require(inventory(s,a,key)=={key:versions[key]})
    print("Positive control: unretained version removed. COMPLIANCE version delete and shorten denied; exact data recovered again.")
    print("Protected synthetic version retained until UTC:",expiry.isoformat())

def cleanup(s,a,key):
    # Only the exact provisioned bucket, tagged scope, expected owner/region and bounded known keys.
    require(s.get_bucket_location(**a)["LocationConstraint"]==REGION)
    require(s.get_bucket_tagging(**a)["TagSet"]==[TAG])
    versions=inventory(s,a,key)
    if key in versions:
        r=s.get_object_retention(**a,Key=key,VersionId=versions[key])["Retention"]
        require(r["Mode"]=="COMPLIANCE" and r["RetainUntilDate"]<=datetime.now(timezone.utc))
    for k,v in versions.items():
        s.delete_object(**a,Key=k,VersionId=v)
    require(not inventory(s,a,key))
    s.delete_bucket(**a)
    try:
        s.list_object_versions(**a,MaxKeys=1)
    except ClientError as e:
        require(e.response.get("ResponseMetadata",{}).get("HTTPStatusCode")==404
                and e.response.get("Error",{}).get("Code")=="NoSuchBucket")
    else:
        raise ValueError("bucket absence not verified")
    print("Cleanup: exact synthetic versions removed and tagged bucket absence verified.")

def main():
    p=argparse.ArgumentParser(); p.add_argument("phase",choices=ROLES); phase=p.parse_args().phase
    account=os.environ["ACCOUNT"]
    require(len(account)==12 and account.isascii() and account.isdigit())
    checkpoint("role-and-free-plan")
    plan(phase,account)
    event,batch,raw,key=fixture()
    a=args(account)
    with closing(client()) as s:
        if phase=="provision": provision(s,a,key)
        elif phase=="write": write(s,a,account,event,batch,raw,key)
        elif phase=="verify": verify(s,a,account,raw,key)
        else: cleanup(s,a,key)

if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        # Allowlisted diagnostic categories only; never raw SDK exceptions/identifiers.
        category="local-check"
        if isinstance(exc,ClientError):
            value=exc.response.get("Error",{}).get("Code")
            if value in {"AccessDenied","AccessDeniedException","InvalidRequest","InvalidArgument","NoSuchBucket",
                         "PreconditionFailed","MalformedXML","InvalidDigest","BadDigest","OperationAborted"}:
                category=value
            else:
                category="aws-client-error"
        elif type(exc).__name__ in {"SSLError","EndpointConnectionError","ConnectTimeoutError","ReadTimeoutError",
                                   "IntakeError","FileNotFoundError","CalledProcessError","OperationalError"}:
            category=type(exc).__name__
        print("Bounded WORM stage blocked:",CHECKPOINT,category,"; no blind retry.",flush=True)
        raise SystemExit(1)
