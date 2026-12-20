"""Export a stopped, protected audit snapshot to a trusted OTLP HTTPS collector.

No automatic retry: delivery may have succeeded even if the acknowledgment was lost.
No prompt, argument, tool output, credential, or arbitrary metadata is exported.
"""
import argparse
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
from urllib.request import Request, build_opener, HTTPSHandler, ProxyHandler
from gate_core import GateError
from governance import require, identifier, origin, unique_object
from providers import NoRedirect

MAX_BYTES = 1024 * 1024
MAX_ROWS = 1000
OPERATIONS = {"invoke", "approve", "pending", "stop"}
OUTCOMES = {"ALLOW","DENY","ERROR","APPROVAL_REQUIRED","APPROVED","OK","STOPPED"}


def load_snapshot(path):
    path = Path(path).absolute()
    require(path.resolve() == path, "Snapshot path must be nonsymlink")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and not meta.st_mode & 0o022 and
                0 < meta.st_size <= MAX_BYTES, "Unsafe snapshot")
        # The live runtime holds an exclusive lock. Never export a partial live journal.
        fcntl.flock(stream.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
        raw = stream.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES and raw.endswith(b"\n"), "Incomplete snapshot")
    rows = raw.splitlines()
    require(0 < len(rows) <= MAX_ROWS and len(rows) % 2 == 0, "Snapshot row limit or incomplete pair")
    records = []
    seen = set()
    for i in range(0, len(rows), 2):
        pair = []
        for rawrow, event in zip(rows[i:i+2], ("INTENT","RESULT")):
            require(len(rawrow) <= 2048, "Invalid audit row")
            row = json.loads(rawrow, object_pairs_hook=unique_object)
            keys = {"timestamp","event","id","principal","operation"}
            if event == "RESULT":
                keys.add("outcome")
            require(type(row) is dict and set(row) == keys and row["event"] == event, "Invalid audit schema")
            require(type(row["id"]) is str and re.fullmatch("[0-9a-f]{32}",row["id"]), "Invalid correlation")
            identifier(row["principal"])
            require(type(row["operation"]) is str and row["operation"] in OPERATIONS, "Invalid operation")
            if event == "RESULT":
                require(type(row["outcome"]) is str and row["outcome"] in OUTCOMES, "Invalid outcome")
            require(type(row["timestamp"]) is str and len(row["timestamp"]) <= 64, "Invalid timestamp")
            ts = datetime.fromisoformat(row["timestamp"])
            require(ts.tzinfo is not None and ts >= datetime(2020,1,1,tzinfo=timezone.utc), "Invalid timestamp")
            pair.append((row,ts))
        intent,result = pair[0][0],pair[1][0]
        require(all(intent[k] == result[k] for k in ("id","principal","operation"))
                and intent["id"] not in seen, "Audit pair mismatch")
        seen.add(intent["id"])
        for row,ts in pair:
            attrs=[{"key":"agentic."+k,"value":{"stringValue":row[k]}}
                   for k in ("id","principal","operation","event")]
            if row["event"] == "RESULT":
                attrs.append({"key":"agentic.outcome","value":{"stringValue":row["outcome"]}})
            epoch_delta=ts-datetime(1970,1,1,tzinfo=timezone.utc)
            nanos=(epoch_delta.days*86400+epoch_delta.seconds)*1_000_000_000+epoch_delta.microseconds*1000
            records.append({"timeUnixNano":str(nanos),
                            "severityNumber":9,"body":{"stringValue":"agentic.audit."+row["event"].lower()},
                            "attributes":attrs})
    return {"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agentic-sec-gate"}}]},
                            "scopeLogs":[{"scope":{"name":"agentic.audit"},"logRecords":records}]}]},len(records)


def export_snapshot(path, endpoint, *, ca_file=None, cert_file=None, key_file=None):
    document, count = load_snapshot(path)
    require(bool(cert_file)==bool(key_file),"Both client certificate and key are required")
    ctx=ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    if cert_file:
        ctx.load_cert_chain(certfile=cert_file,keyfile=key_file)
    opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ctx))
    request=Request(origin(endpoint)+"/v1/logs",data=json.dumps(document,separators=(",",":")).encode(),
                    headers={"Content-Type":"application/json","Accept":"application/json"},method="POST")
    with opener.open(request,timeout=8) as response:
        require(response.status==200,"Collector did not acknowledge")
        raw=response.read(16385)
        require(len(raw)<=16384,"Collector response too large")
        reply=json.loads(raw,object_pairs_hook=unique_object)
        require(type(reply) is dict and set(reply)<= {"partialSuccess"},"Invalid collector reply")
        partial=reply.get("partialSuccess",{})
        require(type(partial) is dict and set(partial)<={"rejectedLogRecords","errorMessage"},
                "Invalid partial success response")
        rejected=partial.get("rejectedLogRecords",0)
        warning=partial.get("errorMessage","")
        require((type(rejected) is int and rejected==0 or type(rejected) is str and rejected=="0")
                and type(warning) is str,"Collector rejected records or sent malformed acknowledgment")
    # Never echo remote free-form warnings which may contain sensitive metadata.
    result={"status":"ACKNOWLEDGED","records":count,"durable_delivery":"not_proven"}
    if warning:
        result["collector_warning"]="present (message redacted)"
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--snapshot",required=True)
    p.add_argument("--endpoint",required=True)
    p.add_argument("--ca-file")
    p.add_argument("--cert-file")
    p.add_argument("--key-file")
    a=p.parse_args()
    try:
        print(json.dumps(export_snapshot(a.snapshot,a.endpoint,ca_file=a.ca_file,
                                        cert_file=a.cert_file,key_file=a.key_file)))
        return 0
    except (GateError,OSError,ValueError,TypeError,OverflowError,RecursionError):
        print("Audit export incomplete or delivery uncertain; reconcile before retry.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
