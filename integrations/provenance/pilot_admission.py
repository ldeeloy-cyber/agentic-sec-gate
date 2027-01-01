"""Offline admission of a signed, externally supplied pilot evidence packet.

An operator independently pins the approved non-production plan and the
environment owner's Ed25519 public key. This verifies exact scope, signature,
claimed thresholds/control coverage and artifact bytes, not the truth of the
claims, independence of the signer, real fault domains or release approval.
No connection to any pilot, mutation, service provisioning or GA decision.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

from integrations.provenance.verify import (
    bounded_read, decode, digest, open_regular, require,
    unchanged, verify_signature,
)

SCOPE="isolated-nonproduction-pilot"
MAX_EVIDENCE=2*1024*1024
MAX_TOTAL=20*1024*1024
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
COMMIT=re.compile(r"[0-9a-f]{40}")
CONTROLS={
    "siem-worm":(
        "authorized_remote_endpoints","mutual_tls_identity_scope","cross_tenant_index_deny",
        "cross_tenant_archive_deny","immutable_protected_version","admin_delete_and_reduce_denied",
        "outage_replay_reconciliation","independent_detached_restore","retention_threshold_alarm",
        "remote_alert_correlation"),
    "multi-host-ha":(
        "independent_fault_domains","identity_tls_rotation","synchronous_replica_observed",
        "old_writer_fenced_before_promotion","network_partition_single_writer","concurrent_one_use_grants",
        "kill_rate_state_propagation","committed_state_recovery","replacement_redundancy_and_failback",
        "measured_rto_rpo"),
}
PLAN_KEYS={"schema_version","scope","gate","pilot_id","source_commit","owner","owner_key_sha256",
           "run_nonce","thresholds"}
STATEMENT_KEYS={"schema_version","scope","gate","pilot_id","source_commit","owner","run_nonce",
                "plan_sha256","controls","measurements"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact(value,keys):
    require(type(value) is dict and set(value)==keys,"Pilot evidence schema mismatch")


def integer(value,lower,upper):
    require(type(value) is int and lower<=value<=upper,"Pilot measurement or threshold range")
    return value


def identity(value):
    require(type(value) is str and ID.fullmatch(value),"Invalid pilot identity")
    return value


def validate_plan(raw,expected_sha,expected_commit,expected_owner_key):
    require(sha(raw)==digest(expected_sha),"Approved plan pin mismatch")
    plan=decode(raw)
    exact(plan,PLAN_KEYS)
    require(type(plan["schema_version"]) is int and plan["schema_version"]==1 and plan["scope"]==SCOPE,
            "Invalid pilot plan scope")
    require(type(plan["gate"]) is str and plan["gate"] in CONTROLS,"Invalid pilot gate")
    identity(plan["owner"]);identity(plan["pilot_id"])
    require(type(expected_commit) is str and COMMIT.fullmatch(expected_commit)
            and plan["source_commit"]==expected_commit,"Pilot plan source mismatch")
    require(plan["owner_key_sha256"]==digest(expected_owner_key),"Pilot plan signer mismatch")
    digest(plan["run_nonce"])
    p=plan["thresholds"]
    if plan["gate"]=="siem-worm":
        exact(p,{"min_remaining_retention_seconds"})
        integer(p["min_remaining_retention_seconds"],1,315360000)
    else:
        exact(p,{"min_fault_domains","max_rto_seconds","max_rpo_seconds"})
        integer(p["min_fault_domains"],2,16)
        integer(p["max_rto_seconds"],1,86400)
        integer(p["max_rpo_seconds"],0,86400)
    return plan


def validate_claims(raw,plan,plan_sha):
    value=decode(raw)
    exact(value,STATEMENT_KEYS)
    require(type(value["schema_version"]) is int and value["schema_version"]==1
            and value["plan_sha256"]==plan_sha
            and all(value[k]==plan[k] for k in ("scope","gate","pilot_id","source_commit","owner","run_nonce")),
            "Pilot statement differs from approved plan")
    checks=value["controls"]
    labels=CONTROLS[plan["gate"]]
    require(type(checks) is list and len(checks)==len(labels),"Missing pilot controls")
    seen=set();artifacts={}
    for row in checks:
        exact(row,{"control","result","artifact_sha256","size_bytes"})
        label=row["control"]
        require(type(label) is str and label in labels and label not in seen
                and row["result"]=="PASSED","Unexpected, duplicate or failed pilot control")
        seen.add(label)
        key=digest(row["artifact_sha256"])
        size=integer(row["size_bytes"],1,MAX_EVIDENCE)
        require(key not in artifacts,"Duplicate control artifact")
        artifacts[key]=size
    require(seen==set(labels) and sum(artifacts.values())<=MAX_TOTAL,"Pilot evidence budget or coverage")
    m=value["measurements"];p=plan["thresholds"]
    if plan["gate"]=="siem-worm":
        exact(m,{"remaining_retention_seconds","unauthorized_access_count","unreconciled_batches"})
        integer(m["remaining_retention_seconds"],p["min_remaining_retention_seconds"],315360000)
        integer(m["unauthorized_access_count"],0,0)
        integer(m["unreconciled_batches"],0,0)
    else:
        exact(m,{"fault_domains","rto_seconds","rpo_seconds","lost_committed_grants","unauthorized_invocations"})
        integer(m["fault_domains"],p["min_fault_domains"],16)
        integer(m["rto_seconds"],0,p["max_rto_seconds"])
        integer(m["rpo_seconds"],0,p["max_rpo_seconds"])
        integer(m["lost_committed_grants"],0,0)
        integer(m["unauthorized_invocations"],0,0)
    return value,artifacts


def private_directory(directory):
    root=Path(directory).absolute()
    require(root.resolve(strict=True)==root,"Symlink evidence directory")
    meta=root.stat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid==os.geteuid() and not meta.st_mode&0o077,
            "Pilot artifacts must be in owner-only directory")
    return root


def verify_artifact(directory,sha256,size):
    # No statement-controlled paths. Verify private regular file and exact bytes
    # on the same descriptor before reporting any admitted evidence.
    path=directory/("sha256-"+digest(sha256))
    stream,before=open_regular(path)
    with stream:
        require(before.st_uid==os.geteuid() and not before.st_mode&0o077 and before.st_nlink==1
                and before.st_size==size,"Pilot artifact privacy or size mismatch")
        raw=stream.read(size+1)
        require(len(raw)==size and sha(raw)==sha256 and unchanged(before,os.fstat(stream.fileno())),
                "Pilot artifact integrity mismatch")


def open_registry(directory):
    root=private_directory(directory)
    before=root.stat()
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        meta=os.fstat(fd)
        require((meta.st_dev,meta.st_ino)==(before.st_dev,before.st_ino)
                and stat.S_ISDIR(meta.st_mode) and meta.st_uid==os.geteuid()
                and not meta.st_mode&0o077,"Unsafe admission registry")
        return fd
    except BaseException:
        os.close(fd)
        raise


def receipt_bytes(receipt):
    payload=(json.dumps(receipt,sort_keys=True,allow_nan=False)+"\n").encode()
    require(len(payload)<=4096,"Admission receipt size limit")
    return payload


def publish_registry_receipt(fd,name,receipt,duplicate_message):
    """Publish complete redacted JSON bytes atomically, never replace an entry."""
    require(type(name) is str and re.fullmatch(r"(?:nonce|review)-[0-9a-f]{64}\.json",name),
            "Invalid registry receipt name")
    temp=".admission-"+secrets.token_hex(16)
    created=False
    try:
        payload=receipt_bytes(receipt)
        out=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        created=True
        with os.fdopen(out,"wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
        except FileExistsError:
            require(False,duplicate_message)
        os.unlink(temp,dir_fd=fd)
        created=False
        os.fsync(fd)
        return receipt
    finally:
        if created:
            os.unlink(temp,dir_fd=fd)


def record_receipt(directory,nonce,result):
    """Atomically consume a nonce in one trusted, private local registry.

    A receipt is not independent evidence or a release decision. The owner
    must protect the registry from deletion, rollback and unauthorized writes.
    """
    fd=open_registry(directory)
    try:
        admission_id=sha(bytes.fromhex(digest(nonce)))
        receipt={**result,"receipt_recorded":True,"admission_id":admission_id}
        return publish_registry_receipt(fd,"nonce-"+admission_id+".json",receipt,
                                        "Pilot run nonce already consumed in this registry")
    finally:
        os.close(fd)


def verify_packet(*,plan_path,plan_sha256,source_commit,statement_path,signature_path,
                  public_key_path,key_sha256,artifact_directory):
    """Verify one exact owner packet; return verified plan, claims and summary."""

    plan_raw=bounded_read(plan_path,4096)
    plan=validate_plan(plan_raw,plan_sha256,source_commit,key_sha256)
    raw=bounded_read(statement_path,32768)
    signature=bounded_read(signature_path,64)
    key=bounded_read(public_key_path,4096)
    # Signature checked against independently configured key before artifact reads.
    verify_signature(raw,signature,key,key_sha256)
    claims,artifacts=validate_claims(raw,plan,plan_sha256)
    root=private_directory(artifact_directory)
    for sha256,size in artifacts.items():
        verify_artifact(root,sha256,size)
    result={"status":"ADMITTED_FOR_REVIEW","scope":SCOPE,"gate":plan["gate"],
            "source_commit":source_commit,"plan_sha256":plan_sha256,
            "statement_sha256":sha(raw),"owner_key_sha256":key_sha256,
            "verified_artifact_count":len(artifacts),"claimed_measurements":claims["measurements"],
            "signature_valid_against_configured_key":True,"independent_observation_verified":False,
            "production_acceptance":False,"review_required":True,"receipt_recorded":False}
    return plan,claims,result


def admit(*,plan_path,plan_sha256,source_commit,statement_path,signature_path,
          public_key_path,key_sha256,artifact_directory,receipt_directory=None):
    plan,_,result=verify_packet(plan_path=plan_path,plan_sha256=plan_sha256,
        source_commit=source_commit,statement_path=statement_path,signature_path=signature_path,
        public_key_path=public_key_path,key_sha256=key_sha256,artifact_directory=artifact_directory)
    if receipt_directory is None:
        return result  # library-only dry verification; no replay protection
    registry=private_directory(receipt_directory)
    require(registry!=private_directory(artifact_directory),"Admission registry must be separate from raw evidence")
    return record_receipt(registry,plan["run_nonce"],result)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("plan","statement","signature","public-key","artifacts","receipt-directory"):
        p.add_argument("--"+arg,type=Path,required=True)
    for arg in ("plan-sha256","source-commit","key-sha256"):
        p.add_argument("--"+arg,required=True)
    a=p.parse_args(argv)
    try:
        result=admit(plan_path=a.plan,plan_sha256=a.plan_sha256,source_commit=a.source_commit,
                     statement_path=a.statement,signature_path=a.signature,public_key_path=a.public_key,
                     key_sha256=a.key_sha256,artifact_directory=a.artifacts,
                     receipt_directory=a.receipt_directory)
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0
    except Exception:
        print("Pilot evidence admission failed; no pilot/release approval granted.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
