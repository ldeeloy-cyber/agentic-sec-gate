"""Synthetic AWS placement metadata tests; no provider/account access."""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import importlib.util
import json
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from admin import aws_ha_metadata as ha
from admin import aws_trial_preflight as aws

NOW=datetime(2026,12,28,tzinfo=timezone.utc)
ACCOUNT="123456789012"
REGION="us-east-2"
VPC="vpc-1234567890abcdef0"
COMMIT="a"*40
PLAN={"schema_version":1,"scope":"isolated-nonproduction-pilot","account":ACCOUNT,"region":REGION,
      "pilot_id":"qa-demo","source_commit":COMMIT,"vpc":VPC,"nonce":"b"*64,
      "nodes":[{"role":"primary","instance_id":"i-00000000000000001","private_ip":"10.1.1.5"},
               {"role":"standby","instance_id":"i-00000000000000002","private_ip":"10.1.2.5"}]}
IDENTITY={"arn":"arn:aws:sts::123456789012:assumed-role/LabObserver/operator"}
BILLING={"plan":"FREE","status":"ACTIVE","credits":100,"currency":"USD","expires":"2027-06-01T00:00:00Z"}
HOSTS=[{"owner":ACCOUNT,"hosts":[{"id":n["instance_id"],"zone":REGION+z,"vpc":VPC,
        "subnet":"subnet-0000000000000000"+str(i),"private":n["private_ip"],"state":"running",
        "imds":"required","tag_pilot":[PLAN["pilot_id"]],"tag_role":[n["role"]],"tag_source":[COMMIT]}
        for i,(n,z) in enumerate(zip(PLAN["nodes"],"ab"),start=1)]}]
ZONES=[{"id":"use2-az"+str(i),"name":REGION+s,"region":REGION,"state":"available","type":"availability-zone"}
       for i,s in enumerate("ab",start=1)]


class PlacementTests(unittest.TestCase):
    def collect(self,plan=PLAN,identity=IDENTITY,billing=BILLING,hosts=HOSTS,zones=ZONES):
        responses=(identity,billing,hosts,zones);self.calls=[]
        def call(*args):
            self.calls.append(args)
            return responses[len(self.calls)-1]
        return ha.collect(plan,call=call,now=NOW)

    def test_initial_pair_matches_collector_and_preserves_controls(self):
        from datetime import timedelta
        from admin.aws_compute_lifecycle import TAG
        from admin.aws_ha_pair import initial_pair

        hosts = deepcopy(HOSTS)
        plan = dict(PLAN, pilot_id=TAG)
        rows = hosts[0]["hosts"]
        args = (rows[0]["subnet"], rows[1]["subnet"], "sg-12345678",
                NOW, NOW + timedelta(minutes=30), "qa-pair-00000001")
        pair = initial_pair(*args, COMMIT)
        self.assertEqual(len({s["ClientToken"] for s in pair.values()}), 2)
        for row, node in zip(rows, plan["nodes"]):
            spec = pair[node["role"]]
            self.assertEqual(spec["NetworkInterfaces"][0]["SubnetId"], row["subnet"])
            self.assertEqual(spec["MetadataOptions"]["HttpTokens"], "required")
            self.assertEqual(spec["InstanceInitiatedShutdownBehavior"], "terminate")
            self.assertTrue(spec["BlockDeviceMappings"][0]["Ebs"]["Encrypted"])
            self.assertIn("agentic-pilot-expire.timer", spec["UserData"])
            for resource in spec["TagSpecifications"]:
                tags = {t["Key"]: t["Value"] for t in resource["Tags"]}
                self.assertEqual(tags["AgenticSecGateRole"], node["role"])
                self.assertEqual(tags["AgenticSecGateSource"], COMMIT)
                if resource["ResourceType"] == "instance":
                    for field in ("pilot", "role", "source"):
                        row["tag_" + field] = [tags["AgenticSecGate" + field.title()]]
        self.assertEqual(self.collect(plan=plan, hosts=hosts)["distinct_standard_az_count"], 2)
        with self.assertRaises(aws.PreflightError):
            self.collect(plan=dict(plan, source_commit="b"*40), hosts=hosts)
        for bad in (None, "0"*40, "a"*39, COMMIT+"\n", "g"*40):
            with self.assertRaises(ValueError):
                initial_pair(*args, bad)
        with self.assertRaises(ValueError):
            initial_pair(args[0], args[0], *args[2:], COMMIT)

    def test_reports_two_distinct_provider_zones_without_exposing_identity(self):
        out=self.collect()
        self.assertEqual(out["status"],"DISTINCT_STANDARD_AZS_REPORTED")
        self.assertEqual(out["distinct_standard_az_count"],2)
        self.assertEqual([c[2] for c in self.calls],["get-caller-identity","get-account-plan-state",
                         "describe-instances","describe-availability-zones"])
        self.assertEqual(self.calls[2][4],("--instance-ids",*tuple(n["instance_id"] for n in PLAN["nodes"])))
        self.assertEqual(out,self.collect())
        self.assertEqual(len({r["placement_commitment"] for r in out["bindings"]}),2)
        encoded=json.dumps(out)
        for raw in (ACCOUNT,VPC,PLAN["nonce"],"use2-az1","subnet-00000000000000001",
                    PLAN["nodes"][0]["instance_id"],PLAN["nodes"][0]["private_ip"],IDENTITY["arn"]):
            self.assertNotIn(raw,encoded)
        for key in ("resource_creation_attempted","network_isolation_verified","db_endpoint_verified",
                    "independent_observation_verified","fencing_verified","rto_rpo_verified","production_acceptance"):
            self.assertIs(out[key],False)

    def test_root_or_wrong_account_denied_before_billing(self):
        for arn in ("arn:aws:iam::123456789012:root","arn:aws:iam::123456789012:user/test",
                    "arn:aws:sts::000000000000:assumed-role/LabObserver/operator"):
            with self.subTest(arn=arn),self.assertRaises(aws.PreflightError):
                self.collect(identity={"arn":arn})
            self.assertEqual(len(self.calls),1)
        with self.assertRaises(aws.PreflightError):
            self.collect(billing=BILLING|{"plan":"PAID"})
        self.assertEqual(len(self.calls),2)

    def test_wrong_tag_address_or_instance_placement_rejected(self):
        for key,value in (("state","stopped"),("imds","optional"),("tag_role",["standby"]),
                          ("tag_source",["c"*40]),("tag_pilot",["other"]),
                          ("private","10.1.1.99"),("vpc","vpc-00000000000000000"),
                          ("id","i-00000000000000009"),("zone",REGION+"b"),
                          ("subnet",HOSTS[0]["hosts"][1]["subnet"])):
            hosts=deepcopy(HOSTS);hosts[0]["hosts"][0][key]=value
            with self.subTest(key=key),self.assertRaises(aws.PreflightError):
                self.collect(hosts=hosts)
        for hosts in ([],[{"owner":"000000000000","hosts":HOSTS[0]["hosts"]}],
                      [{"owner":ACCOUNT,"hosts":[HOSTS[0]["hosts"][0]]}],
                      [{"owner":ACCOUNT,"hosts":[HOSTS[0]["hosts"][0]]*2}]):
            with self.subTest(hosts=hosts),self.assertRaises(aws.PreflightError):
                self.collect(hosts=hosts)

    def test_zone_alias_or_nonstandard_zone_rejected(self):
        for key,value in (("id",ZONES[1]["id"]),("name",ZONES[1]["name"]),("type","local-zone"),
                          ("state","unavailable"),("region","us-east-1")):
            zones=deepcopy(ZONES);zones[0][key]=value
            with self.subTest(key=key),self.assertRaises(aws.PreflightError):
                self.collect(zones=zones)

    def test_invalid_plan_stops_before_cloud_call_and_pin_is_private(self):
        plan=deepcopy(PLAN);plan["nodes"][1]["instance_id"]=plan["nodes"][0]["instance_id"]
        with self.assertRaises(aws.PreflightError):
            self.collect(plan=plan)
        self.assertEqual(self.calls,[])
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"approved.json";raw=json.dumps(PLAN).encode();pin=hashlib.sha256(raw).hexdigest()
            path.write_bytes(raw);path.chmod(0o600)
            self.assertEqual(ha.load_plan(path,pin),PLAN)
            with self.assertRaises(aws.PreflightError):ha.load_plan(path,"0"*64)
            path.chmod(0o644)
            with self.assertRaises(aws.PreflightError):ha.load_plan(path,pin)
            path.chmod(0o600);link=Path(tmp)/"link";link.symlink_to(path)
            with self.assertRaises(aws.PreflightError):ha.load_plan(link,pin)

    @unittest.skipUnless(importlib.util.find_spec("jmespath"),"hash-locked SDK projection lane only")
    def test_real_jmespath_projection_from_synthetic_provider_response(self):
        import jmespath
        raw={"Reservations":[{"OwnerId":ACCOUNT,"Instances":[
            {"InstanceId":n["instance_id"],"Placement":{"AvailabilityZone":REGION+z},
             "VpcId":VPC,"SubnetId":"subnet-0000000000000000"+str(i),"PrivateIpAddress":n["private_ip"],
             "State":{"Name":"running"},"MetadataOptions":{"HttpTokens":"required"},
             "Tags":[{"Key":"AgenticSecGatePilot","Value":PLAN["pilot_id"]},
                     {"Key":"AgenticSecGateRole","Value":n["role"]},{"Key":"AgenticSecGateSource","Value":COMMIT},
                     {"Key":"Unrelated","Value":"never projected"}]}
            for i,(n,z) in enumerate(zip(PLAN["nodes"],"ab"),start=1)]}]}
        self.assertEqual(jmespath.search(aws.HOST_QUERY,raw),HOSTS)
        self.assertEqual(jmespath.search(aws.PLACEMENT_QUERY,{"AvailabilityZones":[
            {"ZoneId":z["id"],"ZoneName":z["name"],"RegionName":z["region"],"State":z["state"],
             "ZoneType":z["type"]} for z in ZONES]}),ZONES)
        self.assertEqual(jmespath.search(aws.IDENTITY_QUERY,{"Arn":IDENTITY["arn"],"Account":ACCOUNT}),IDENTITY)
        self.assertEqual(jmespath.search(aws.PLAN_QUERY,{"accountPlanType":"FREE","accountPlanStatus":"ACTIVE",
            "accountPlanRemainingCredits":{"amount":100,"unit":"USD"},"accountPlanExpirationDate":BILLING["expires"]}),BILLING)

    def test_instance_cli_requires_exact_two_ids_and_never_accepts_options(self):
        ok=subprocess.CompletedProcess([],0,stdout=json.dumps(HOSTS).encode(),stderr=b"not printed")
        good=("--instance-ids",PLAN["nodes"][0]["instance_id"],PLAN["nodes"][1]["instance_id"])
        with patch.object(aws.subprocess,"run",return_value=ok) as run:
            self.assertEqual(aws.cli(REGION,"ec2","describe-instances",aws.HOST_QUERY,good),HOSTS)
            self.assertEqual(run.call_args.args[0][-3:],list(good))
        with patch.object(aws.subprocess,"run") as run:
            for extra in ((),("--instance-ids",good[1]),("--instance-ids",good[1],good[1]),
                          ("--endpoint-url",good[1],good[2]),("--instance-ids",good[1],"--no-verify-ssl")):
                with self.subTest(extra=extra),self.assertRaises(aws.PreflightError):
                    aws.cli(REGION,"ec2","describe-instances",aws.HOST_QUERY,extra)
            run.assert_not_called()


if __name__=="__main__":
    unittest.main()
