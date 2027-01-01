"""Read-only AWS trial discovery for an operator-authorized isolated lab.

Runs fixed AWS CLI metadata requests in an already authenticated CloudShell
or other trusted CLI session. Does not obtain credentials or provision any
resource. This is eligibility/discovery, not authorization or proof of cost.
"""
import argparse
from datetime import datetime, timezone
import json
import math
import os
import re
import subprocess
import sys

REGION=re.compile(r"[a-z]{2}-[a-z]+-[1-9][0-9]?")
ZONE=re.compile(r"[a-z0-9]+-az[1-9][0-9]*")
INSTANCE=re.compile(r"[a-z0-9][a-z0-9.-]{1,31}")
IDENTITY_QUERY="{arn:Arn}"
ASSUMED_ROLE=re.compile(r"arn:aws:sts::[0-9]{12}:assumed-role/[A-Za-z0-9_+=,.@-]{1,64}/[A-Za-z0-9_+=,.@-]{2,64}")
PLAN_QUERY="{plan:accountPlanType,status:accountPlanStatus,credits:accountPlanRemainingCredits.amount,currency:accountPlanRemainingCredits.unit,expires:accountPlanExpirationDate}"
ZONE_QUERY="AvailabilityZones[].{id:ZoneId,region:RegionName,state:State,type:ZoneType}"
PLACEMENT_QUERY="AvailabilityZones[].{id:ZoneId,name:ZoneName,region:RegionName,state:State,type:ZoneType}"
HOST_QUERY="Reservations[].{owner:OwnerId,hosts:Instances[].{id:InstanceId,zone:Placement.AvailabilityZone,vpc:VpcId,subnet:SubnetId,private:PrivateIpAddress,state:State.Name,imds:MetadataOptions.HttpTokens,tag_pilot:Tags[?Key==\'AgenticSecGatePilot\'].Value,tag_role:Tags[?Key==\'AgenticSecGateRole\'].Value,tag_source:Tags[?Key==\'AgenticSecGateSource\'].Value}}"
INSTANCE_ID=re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})")
TYPE_QUERY="InstanceTypes[].{type:InstanceType,eligible:FreeTierEligible,vcpu:VCpuInfo.DefaultVCpus,memory_mib:MemoryInfo.SizeInMiB,architectures:ProcessorInfo.SupportedArchitectures,usage:SupportedUsageClasses,root:SupportedRootDeviceTypes}"
OFFER_QUERY="InstanceTypeOfferings[].{type:InstanceType,zone:Location}"
MAX_ROWS=1000


class PreflightError(ValueError):
    pass


def require(ok):
    if not ok:
        raise PreflightError("Invalid or incomplete AWS trial metadata")


def unique(pairs):
    result={}
    for key,value in pairs:
        require(key not in result)
        result[key]=value
    return result


def reject_constant(_):
    raise PreflightError("Invalid numeric input")


def cli(region,service,operation,query,extra=()):
    require(type(region) is str and REGION.fullmatch(region))
    allowed={("sts","get-caller-identity",IDENTITY_QUERY),("freetier","get-account-plan-state",PLAN_QUERY),("ec2","describe-availability-zones",ZONE_QUERY),
             ("ec2","describe-instance-types",TYPE_QUERY),("ec2","describe-instance-type-offerings",OFFER_QUERY),
             ("ec2","describe-availability-zones",PLACEMENT_QUERY),("ec2","describe-instances",HOST_QUERY)}
    require((service,operation,query) in allowed)
    if service=="freetier":
        require(region=="us-east-1" and not extra)
        endpoint="https://freetier.us-east-1.api.aws"
    elif service=="sts":
        require(region=="us-east-1" and not extra)
        endpoint="https://sts.us-east-1.amazonaws.com"
    else:
        if operation=="describe-instances":
            require(type(extra) is tuple and len(extra)==3 and extra[0]=="--instance-ids"
                    and all(type(v) is str and INSTANCE_ID.fullmatch(v) for v in extra[1:])
                    and extra[1]!=extra[2])
        elif operation=="describe-availability-zones":
            require(extra==("--filters","Name=state,Values=available","Name=zone-type,Values=availability-zone"))
        elif operation=="describe-instance-types":
            require(extra==("--filters","Name=free-tier-eligible,Values=true"))
        else:
            require(type(extra) is tuple and len(extra)==4
                    and extra[:3]==("--location-type","availability-zone-id","--filters")
                    and type(extra[3]) is str and extra[3].startswith("Name=instance-type,Values="))
            requested=extra[3].split("=",2)[2].split(",")
            require(1<=len(requested)<=100 and len(set(requested))==len(requested)
                    and all(INSTANCE.fullmatch(name) for name in requested))
        endpoint="https://ec2."+region+".amazonaws.com"
    # Explicit official HTTPS origin and bounded timeouts. Use the operator's
    # approved existing CLI auth session; never print raw response/error.
    args=["aws",service,operation,"--region",region,"--endpoint-url",endpoint,
          "--query",query,"--output","json","--no-cli-pager","--no-cli-auto-prompt",
          "--cli-connect-timeout","5","--cli-read-timeout","10",*extra]
    env={**os.environ,"AWS_PAGER":"","AWS_CLI_AUTO_PROMPT":"off","AWS_MAX_ATTEMPTS":"1"}
    result=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,timeout=30,env=env)
    require(result.returncode==0 and 0<len(result.stdout)<=128*1024)
    return json.loads(result.stdout.decode("utf-8"),object_pairs_hook=unique,parse_constant=reject_constant)


def parse_date(value):
    require(type(value) is str and 1<=len(value)<=40)
    dt=datetime.fromisoformat(value[:-1]+"+00:00" if value.endswith("Z") else value)
    require(dt.tzinfo is not None)
    return dt.astimezone(timezone.utc)


def plan_state(raw,now):
    require(type(raw) is dict and set(raw)=={"plan","status","credits","currency","expires"}
            and raw["plan"] in ("FREE","PAID") and raw["status"] in ("NOT_STARTED","ACTIVE","EXPIRED")
            and type(raw["credits"]) in (int,float) and math.isfinite(raw["credits"])
            and raw["credits"]>=0 and raw["currency"]=="USD")
    expiry=parse_date(raw["expires"])
    return {"plan":raw["plan"],"status":raw["status"],"credits_usd":raw["credits"],
            "expires_utc":expiry.isoformat(),
            "free_active_with_positive_credits":raw["plan"]=="FREE" and raw["status"]=="ACTIVE"
                and raw["credits"]>0 and expiry>now}


def zones(raw,region):
    require(type(raw) is list and len(raw)<=100)
    ids=set()
    for row in raw:
        require(type(row) is dict and set(row)=={"id","region","state","type"}
                and type(row["id"]) is str and ZONE.fullmatch(row["id"])
                and row["region"]==region and row["state"]=="available"
                and row["type"]=="availability-zone" and row["id"] not in ids)
        ids.add(row["id"])
    return sorted(ids)


def eligible_types(raw):
    require(type(raw) is list and len(raw)<=MAX_ROWS)
    result={}
    seen=set()
    keys={"type","eligible","vcpu","memory_mib","architectures","usage","root"}
    for row in raw:
        require(type(row) is dict and set(row)==keys and type(row["type"]) is str and INSTANCE.fullmatch(row["type"])
                and row["type"] not in seen and row["eligible"] is True
                and type(row["vcpu"]) is int and 1<=row["vcpu"]<=4096
                and type(row["memory_mib"]) is int and 1<=row["memory_mib"]<=100_000_000
                and all(type(row[k]) is list and len(row[k])<=32 and all(type(x) is str for x in row[k])
                        for k in ("architectures","usage","root")))
        seen.add(row["type"])
        if "x86_64" in row["architectures"] and "on-demand" in row["usage"] and "ebs" in row["root"]:
            result[row["type"]]={"instance_type":row["type"],"vcpu":row["vcpu"],"memory_mib":row["memory_mib"]}
    require(len(result)<=100)
    return result


def candidates(raw,available,types):
    require(type(raw) is list and len(raw)<=MAX_ROWS)
    by_type={k:set() for k in types}
    for row in raw:
        require(type(row) is dict and set(row)=={"type","zone"} and type(row["type"]) is str
                and row["type"] in types and type(row["zone"]) is str and ZONE.fullmatch(row["zone"]))
        if row["zone"] in available:
            require(row["zone"] not in by_type[row["type"]])
            by_type[row["type"]].add(row["zone"])
    return [types[k]|{"offered_in_available_az_count":len(by_type[k])}
            for k in sorted(types) if len(by_type[k])>=2]


def evaluate(region,call=cli,now=None):
    require(type(region) is str and REGION.fullmatch(region))
    now=now or datetime.now(timezone.utc)
    require(isinstance(now,datetime) and now.tzinfo is not None)
    # Inspect the identity without persisting or returning its ARN. This probe
    # is limited to an operator-approved temporary assumed-role session.
    identity=call("us-east-1","sts","get-caller-identity",IDENTITY_QUERY)
    require(type(identity) is dict and set(identity)=={"arn"} and type(identity["arn"]) is str
            and len(identity["arn"])<=2048)
    report={"schema_version":1,"scope":"authenticated-read-only-metadata","region":region,"trial":None,
            "available_standard_az_count":0,"candidate_instance_types":[],"status":"BLOCKED",
            "resource_creation_attempted":False,"cost_or_capacity_guaranteed":False,
            "write_permissions_verified":False,"fault_domains_observed":False,
            "external_pilot_accepted":False,"production_acceptance":False}
    if not ASSUMED_ROLE.fullmatch(identity["arn"]):
        report["blocker"]="approved_temporary_assumed_role_required"
        return report
    plan=plan_state(call("us-east-1","freetier","get-account-plan-state",PLAN_QUERY),now)
    report["trial"]=plan
    if not plan["free_active_with_positive_credits"]:
        report["blocker"]="free_active_plan_and_positive_unexpired_credits_required"
        return report
    available=zones(call(region,"ec2","describe-availability-zones",ZONE_QUERY,
                    ("--filters","Name=state,Values=available","Name=zone-type,Values=availability-zone")),region)
    report["available_standard_az_count"]=len(available)
    if len(available)<2:
        report["blocker"]="fewer_than_two_available_standard_availability_zones"
        return report
    types=eligible_types(call(region,"ec2","describe-instance-types",TYPE_QUERY,
                              ("--filters","Name=free-tier-eligible,Values=true")))
    if not types:
        report["blocker"]="no_eligible_x86_64_ebs_on_demand_metadata"
        return report
    # Input type names validated above; fixed filter grammar, no shell.
    offers=call(region,"ec2","describe-instance-type-offerings",OFFER_QUERY,
                ("--location-type","availability-zone-id","--filters","Name=instance-type,Values="+",".join(sorted(types))))
    report["candidate_instance_types"]=candidates(offers,available,types)
    if not report["candidate_instance_types"]:
        report["blocker"]="no_eligible_type_offered_in_two_available_zones"
        return report
    report["status"]="TRIAL_METADATA_CHECK_PASSED"
    return report


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--region",required=True)
    a=p.parse_args(argv)
    try:
        result=evaluate(a.region)
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0 if result["status"]=="TRIAL_METADATA_CHECK_PASSED" else 3
    except (OSError,subprocess.SubprocessError,ValueError,TypeError,KeyError,OverflowError):
        print("AWS trial metadata unavailable or invalid; no deployment permitted by this check.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
