"""Recover verified WORM projections without the original intake database.

Requires a receipt exported while that database was intact and its SHA-256
obtained from a separately governed trusted channel. No index, cursor, grant,
or live intake database is modified; recovery publishes a private JSONL file.
"""
import argparse
import json
import sys
import socket
from time import time

from integrations.wazuh.archive_delivery import (
    Archive, ArchiveDelivery, MAX_BATCH, MAX_OBJECT, object_key,
    receipt_digest, version_id,
)
from integrations.wazuh.delivery import digest, encode_rows, publish, read_copy
from integrations.wazuh.remote_ingest import HEX64, canonical, decode, label, require

MAX_RECEIPT=4096
RECEIPT_FIELDS={"schema_version","target","bucket","batch","version_id","object_sha256",
                "requested_until","retain_until","receipt_sha256"}
MANIFEST_FIELDS={"schema_version","tenant","exporter","first_seq","last_seq","event_count","sha256","batch_id"}


def sha(value):
    require(type(value) is str and HEX64.fullmatch(value), "Expected SHA-256")
    return value


def check_manifest(batch, tenant, exporter):
    require(type(batch) is dict and set(batch)==MANIFEST_FIELDS
            and type(batch["schema_version"]) is int and batch["schema_version"]==1
            and batch["tenant"]==tenant and batch["exporter"]==exporter
            and all(type(batch[k]) is int for k in ("first_seq","last_seq","event_count"))
            and 1<=batch["first_seq"]<=batch["last_seq"]<=2**63-1
            and 1<=batch["event_count"]<=MAX_BATCH
            and batch["event_count"]<=batch["last_seq"]-batch["first_seq"]+1,
            "Invalid recovery manifest")
    sha(batch["sha256"])
    require(sha(batch["batch_id"])==digest(canonical({k:v for k,v in batch.items() if k!="batch_id"})),
            "Recovery manifest ID mismatch")


def parse_receipt(raw, expected_sha256, client, exporter):
    """All scope and structural checks precede remote reads."""
    require(type(raw) is bytes and 0<len(raw)<=MAX_RECEIPT and digest(raw)==sha(expected_sha256),
            "Recovery receipt pin mismatch")
    receipt=decode(raw)
    require(type(receipt) is dict and set(receipt)==RECEIPT_FIELDS and canonical(receipt)==raw
            and type(receipt["schema_version"]) is int and receipt["schema_version"]==1,
            "Invalid recovery receipt")
    target,tenant,exporter=ArchiveDelivery.scope(client,exporter)
    require(sha(receipt["target"])==target and receipt["bucket"]==client.bucket,
            "Recovery target mismatch")
    check_manifest(receipt["batch"],tenant,exporter)
    version_id(receipt["version_id"])
    sha(receipt["object_sha256"])
    require(type(receipt["requested_until"]) is int and type(receipt["retain_until"]) is int
            and 0<receipt["requested_until"]<=receipt["retain_until"]<=253402300799,
            "Invalid recovery retention")
    require(sha(receipt["receipt_sha256"])==receipt_digest(target,client.bucket,receipt["batch"],
            receipt["version_id"],receipt["object_sha256"],receipt["requested_until"]),
            "Recovery receipt identity mismatch")
    return receipt


def export_receipt(ledger, client, exporter, batch_id, output):
    """Reverify the exact version before publishing a stable detached receipt."""
    from integrations.wazuh.delivery import private_directory
    private_directory(output)
    result=ledger.verify(client,exporter,batch_id)
    receipt={"schema_version":1,"target":client.target,"bucket":client.bucket,
             "batch":{k:result[k] for k in MANIFEST_FIELDS},"version_id":result["version_id"],
             "object_sha256":result["object_sha256"],"requested_until":result["requested_until"],
             "retain_until":result["receipt_retain_until"],"receipt_sha256":result["receipt_sha256"]}
    raw=canonical(receipt)
    pin=digest(raw)
    parse_receipt(raw,pin,client,exporter)
    name=digest(canonical([client.target,batch_id]))+".receipt.json"
    publish(output,name,raw)
    return {"status":"WORM_RECEIPT_EXPORTED","filename":name,"receipt_file_sha256":pin,
            "batch_id":batch_id,"target":client.target}


def recover(client, exporter, receipt_file, expected_sha256, output=None, min_remaining_seconds=0):
    """Recover projected events, or verify them without any local writes."""
    from integrations.wazuh.delivery import private_directory
    require(type(min_remaining_seconds) is int and 0<=min_remaining_seconds<=3650*86400,
            "Invalid retention alert threshold")
    if output is not None:
        private_directory(output)
    receipt=parse_receipt(read_copy(receipt_file),expected_sha256,client,exporter)
    batch=receipt["batch"]
    raw, observed=client.fetch_version(object_key(exporter,batch["batch_id"]),
                                       receipt["object_sha256"],receipt["retain_until"],receipt["version_id"])
    require(type(raw) is bytes and 0<len(raw)<=MAX_OBJECT and digest(raw)==receipt["object_sha256"]
            and type(observed) is dict and observed.get("version_id")==receipt["version_id"]
            and observed.get("object_sha256")==receipt["object_sha256"]
            and type(observed.get("retain_until")) is int
            and observed["retain_until"]>=receipt["retain_until"]
            and observed["retain_until"]>time(), "Recovery version/retention mismatch")
    payload=decode(raw)
    require(type(payload) is dict and set(payload)=={"manifest","events"}
            and canonical(payload)==raw and canonical(payload["manifest"])==canonical(batch)
            and type(payload["events"]) is list and len(payload["events"])==batch["event_count"],
            "Recovery payload mismatch")
    rows=[]
    for pos,event in enumerate(payload["events"],1):
        require(type(event) is dict and "id" in event,"Invalid recovery event")
        rows.append((pos,event["id"],canonical(event)))
    # The original SQLite sequence may contain gaps for other tenants. The
    # temporary positional index is only for schema/order validation, never
    # published as an original sequence or inserted into the live database.
    jsonl=encode_rows(rows,batch["tenant"],batch["exporter"])
    require(digest(jsonl)==batch["sha256"],"Recovery JSONL digest mismatch")
    remaining=int(observed["retain_until"]-time())
    require(remaining>=min_remaining_seconds,"Archive retention alert threshold reached")
    result={"status":"WORM_PROJECTION_VERIFIED","batch_id":batch["batch_id"],
            "event_count":batch["event_count"],"sha256":batch["sha256"],"target":client.target,
            "retain_until":observed["retain_until"],"retention_remaining_seconds":remaining}
    if output is not None:
        name=digest(canonical([client.target,batch["batch_id"]]))+".recovered.jsonl"
        publish(output,name,jsonl)
        result.update(status="WORM_PROJECTION_RECOVERED",filename=name)
    return result


def monitor_retention(client, exporter, receipt_file, expected_sha256, minimum):
    """Emit only a bounded signal. Never publish data or change object locks."""
    require(type(minimum) is int and 1<=minimum<=3650*86400,"Invalid alarm threshold")
    evidence=recover(client,exporter,receipt_file,expected_sha256)
    remaining=evidence["retention_remaining_seconds"]
    require(evidence["status"]=="WORM_PROJECTION_VERIFIED" and
            type(remaining) is int and remaining>=0,"Unverified retention")
    alarm=remaining<minimum
    return (3 if alarm else 0), {
        "status":"WORM_RETENTION_LOW" if alarm else "WORM_RETENTION_OK",
        "remaining_seconds":remaining,"minimum_seconds":minimum}


def emit_monitor(args,client):
    try:
        if client is None:
            raise ValueError("unavailable")
        code,signal=monitor_retention(client,args.exporter,args.receipt,args.receipt_sha256,
                                      args.min_remaining_seconds)
    except Exception:
        code,signal=2,{"status":"WORM_RETENTION_UNVERIFIED"}
    if code and args.alert_socket is not None:
        try:
            require(args.alert_socket.startswith("/"),"Absolute collector path required")
            with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
                sock.settimeout(2)
                payload=canonical(signal)
                require(sock.sendto(payload,args.alert_socket)==len(payload),"Short alert")
        except Exception:
            signal["forwarding"]="FAILED"
            code=4
    print(json.dumps(signal,sort_keys=True))
    return code


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    commands=p.add_subparsers(dest="command",required=True)
    export=commands.add_parser("export-receipt")
    restore=commands.add_parser("recover")
    audit=commands.add_parser("check-receipt")
    monitor=commands.add_parser("monitor-retention")
    monitor.add_argument("--alert-socket",help="Absolute path to a local Unix datagram collector")
    monitor.add_argument("--min-remaining-seconds",type=int,required=True)
    for command in (export,restore,audit,monitor):
        for name in ("endpoint","tenant","exporter","ca"):
            command.add_argument("--"+name,required=True)
        auth=command.add_mutually_exclusive_group(required=True)
        auth.add_argument("--credential-file")
        auth.add_argument("--aws-session-role",help="Verify a temporary SDK session against this exact AWS role name")
        command.add_argument("--days",type=int,default=30)
        command.add_argument("--aws-region")
        command.add_argument("--aws-account")
    for command in (export,restore):
        command.add_argument("--output",required=True)
    export.add_argument("--state",required=True)
    export.add_argument("--batch-id",required=True)
    for command in (restore,audit,monitor):
        command.add_argument("--receipt",required=True)
        command.add_argument("--receipt-sha256",required=True)
    audit.add_argument("--min-remaining-seconds",type=int,default=0)
    a=p.parse_args(argv)
    try:
        client=Archive(a.endpoint,a.tenant,a.ca,a.credential_file,a.days,aws_region=a.aws_region,
                       aws_account=a.aws_account,aws_session_role=a.aws_session_role)
        if a.command=="monitor-retention":
            return emit_monitor(a,client)
        report=(export_receipt(ArchiveDelivery(a.state),client,a.exporter,a.batch_id,a.output)
                if a.command=="export-receipt" else recover(client,a.exporter,a.receipt,a.receipt_sha256,
                    getattr(a,"output",None),getattr(a,"min_remaining_seconds",0)))
        print(json.dumps(report,sort_keys=True))
        return 0
    except Exception:
        if a.command=="monitor-retention":
            return emit_monitor(a,None)
        print("Archive recovery operation failed; no unverified projection published.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
