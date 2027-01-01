"""AWS placement evidence collector for two already authorized pilot instances.

Read-only control-plane metadata, not a host/DB connectivity test, proof of
independence of reviewers, verified fencing, RPO/RTO or production acceptance.
Requires a temporary role, pinned approved private plan, and active Free plan.
Never create or change resources.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from admin import aws_trial_preflight as aws

PLAN_FIELDS={"schema_version","scope","account","region","pilot_id","source_commit","vpc","nonce","nodes"}
NODE_FIELDS={"role","instance_id","private_ip"}
HOST_FIELDS={"id","zone","vpc","subnet","private","state","imds","tag_pilot","tag_role","tag_source"}
ZONE_FIELDS={"id","name","region","state","type"}
ROLE_SET={"primary","standby"}
VPC=re.compile(r"vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})")
SUBNET=re.compile(r"subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})")
HEX64=re.compile(r"[0-9a-f]{64}")
SHA=re.compile(r"[0-9a-f]{40}")
PILOT=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
ACCOUNT=re.compile(r"[0-9]{12}")
ROLE_ARN=re.compile(r"arn:aws:sts::([0-9]{12}):assumed-role/[A-Za-z0-9_+=,.@-]{1,64}/[A-Za-z0-9_+=,.@-]{2,64}")


def require(check):
    if not check:
        raise aws.PreflightError("AWS placement evidence invalid or incomplete")


def matches(value,pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def exact(value,keys):
    require(type(value) is dict and set(value)==keys)


def private_ip(value):
    require(type(value) is str)
    ip=ipaddress.IPv4Address(value)
    # Require actual RFC1918 addresses; no loopback, link-local or public IP.
    require(any(ip in ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    return str(ip)


def load_plan(path,pin):
    require(matches(pin,HEX64))
    p=Path(path).absolute()
    require(p.resolve(strict=True)==p)
    parent=p.parent.stat()
    require(parent.st_uid==os.geteuid() and not parent.st_mode&0o077)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        meta=os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==os.geteuid()
                and not meta.st_mode&0o077 and meta.st_nlink==1 and 0<meta.st_size<=8192)
        raw=stream.read(8193)
    require(len(raw)==meta.st_size and hmac.compare_digest(hashlib.sha256(raw).hexdigest(),pin))
    return validate_plan(json.loads(raw.decode("utf-8"),object_pairs_hook=aws.unique,parse_constant=aws.reject_constant))


def validate_plan(p):
    exact(p,PLAN_FIELDS)
    require(type(p["schema_version"]) is int and p["schema_version"]==1
            and p["scope"]=="isolated-nonproduction-pilot"
            and matches(p["account"],ACCOUNT) and matches(p["region"],aws.REGION)
            and matches(p["pilot_id"],PILOT) and matches(p["source_commit"],SHA)
            and matches(p["vpc"],VPC) and matches(p["nonce"],HEX64)
            and type(p["nodes"]) is list and len(p["nodes"])==2)
    roles=set();ids=set();ips=set()
    for node in p["nodes"]:
        exact(node,NODE_FIELDS)
        require(type(node["role"]) is str and node["role"] in ROLE_SET and node["role"] not in roles
                and matches(node["instance_id"],aws.INSTANCE_ID) and node["instance_id"] not in ids)
        ip=private_ip(node["private_ip"])
        require(ip not in ips)
        roles.add(node["role"]);ids.add(node["instance_id"]);ips.add(ip)
    return p


def host_rows(raw,p):
    require(type(raw) is list and 1<=len(raw)<=2)
    expected={n["instance_id"]:n for n in p["nodes"]}
    found={}
    for reservation in raw:
        exact(reservation,{"owner","hosts"})
        require(reservation["owner"]==p["account"] and type(reservation["hosts"]) is list
                and 1<=len(reservation["hosts"])<=2)
        for row in reservation["hosts"]:
            exact(row,HOST_FIELDS)
            require(matches(row["id"],aws.INSTANCE_ID) and row["id"] in expected and row["id"] not in found)
            node=expected[row["id"]]
            require(row["state"]=="running" and row["imds"]=="required"
                    and row["vpc"]==p["vpc"] and matches(row["subnet"],SUBNET)
                    and private_ip(row["private"])==node["private_ip"]
                    and type(row["zone"]) is str and re.fullmatch(re.escape(p["region"])+r"[a-z]",row["zone"])
                    and row["tag_pilot"]==[p["pilot_id"]] and row["tag_role"]==[node["role"]]
                    and row["tag_source"]==[p["source_commit"]])
            found[row["id"]]=row
    require(set(found)==set(expected) and len({v["subnet"] for v in found.values()})==2)
    return found


def zone_rows(raw,region):
    require(type(raw) is list and 2<=len(raw)<=100)
    zones={};ids=set()
    for row in raw:
        exact(row,ZONE_FIELDS)
        require(row["region"]==region and row["state"]=="available" and row["type"]=="availability-zone"
                and matches(row["id"],aws.ZONE) and type(row["name"]) is str
                and re.fullmatch(re.escape(region)+r"[a-z]",row["name"])
                and row["name"] not in zones and row["id"] not in ids)
        zones[row["name"]]=row["id"];ids.add(row["id"])
    return zones


def collect(p,call=aws.cli,now=None):
    p=validate_plan(p)
    now=now or datetime.now(timezone.utc)
    require(isinstance(now,datetime) and now.tzinfo is not None)
    identity=call("us-east-1","sts","get-caller-identity",aws.IDENTITY_QUERY)
    exact(identity,{"arn"})
    require(type(identity["arn"]) is str and len(identity["arn"])<=2048)
    arn=ROLE_ARN.fullmatch(identity["arn"])
    require(arn is not None and arn.group(1)==p["account"])
    state=aws.plan_state(call("us-east-1","freetier","get-account-plan-state",aws.PLAN_QUERY),now)
    require(state["free_active_with_positive_credits"])
    ids=tuple(n["instance_id"] for n in p["nodes"])
    observed=host_rows(call(p["region"],"ec2","describe-instances",aws.HOST_QUERY,("--instance-ids",*ids)),p)
    zones=zone_rows(call(p["region"],"ec2","describe-availability-zones",aws.PLACEMENT_QUERY,
                         ("--filters","Name=state,Values=available","Name=zone-type,Values=availability-zone")),p["region"])
    require(all(v["zone"] in zones for v in observed.values()))
    require(len({zones[v["zone"]] for v in observed.values()})==2)
    # A keyed commitment lets the approved reviewer compare private plan and
    # control-plane observations, without exposing account, IPs or resource IDs.
    # The operator-supplied nonce is not a provider signature or timestamp.
    bindings=[]
    for node in sorted(p["nodes"],key=lambda n:n["role"]):
        host=observed[node["instance_id"]]
        payload=json.dumps({"account":p["account"],"region":p["region"],"pilot_id":p["pilot_id"],
                            "source_commit":p["source_commit"],"node":node,"vpc":host["vpc"],
                            "subnet":host["subnet"],"zone_id":zones[host["zone"]]},sort_keys=True,separators=(",",":")).encode()
        bindings.append({"role":node["role"],"placement_commitment":hmac.new(bytes.fromhex(p["nonce"]),payload,hashlib.sha256).hexdigest()})
    return {"schema_version":1,"scope":"aws-read-only-placement-metadata","status":"DISTINCT_STANDARD_AZS_REPORTED",
            "source_commit_tag_observed":p["source_commit"],"region":p["region"],"observed_at_utc":now.astimezone(timezone.utc).isoformat(),
            "running_instance_count":2,"distinct_standard_az_count":2,"imds_v2_required":True,
            "approved_account_and_instance_tags_match":True,"bindings":bindings,
            "resource_creation_attempted":False,"network_isolation_verified":False,"db_endpoint_verified":False,
            "independent_observation_verified":False,"fencing_verified":False,"rto_rpo_verified":False,"production_acceptance":False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan",required=True,type=Path)
    parser.add_argument("--plan-sha256",required=True)
    a=parser.parse_args(argv)
    try:
        print(json.dumps(collect(load_plan(a.plan,a.plan_sha256)),sort_keys=True,allow_nan=False))
        return 0
    except (OSError,subprocess.SubprocessError,ValueError,TypeError,KeyError,OverflowError):
        print("AWS placement evidence unavailable or invalid; no pilot or release approval.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
