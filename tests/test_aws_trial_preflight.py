"""Synthetic discovery tests; no AWS account, CLI or costs are involved."""
from datetime import datetime, timezone
import json
import subprocess
import unittest
from unittest.mock import patch

from admin import aws_trial_preflight as probe

NOW=datetime(2026,12,28,tzinfo=timezone.utc)
REGION="us-east-2"
PLAN={"plan":"FREE","status":"ACTIVE","credits":100.0,"currency":"USD","expires":"2027-06-28T00:00:00Z"}
ZONES=[{"id":zone,"region":REGION,"state":"available","type":"availability-zone"}
       for zone in ("use2-az1","use2-az2","use2-az3")]
TYPES=[{"type":"t3.micro","eligible":True,"vcpu":2,"memory_mib":1024,"architectures":["x86_64"],
        "usage":["on-demand"],"root":["ebs"]}]
OFFERINGS=[{"type":"t3.micro","zone":zone} for zone in ("use2-az1","use2-az2")]
IDENTITY={"arn":"arn:aws:sts::123456789012:assumed-role/LabReadOnly/operator"}
OPERATIONS=["get-caller-identity","get-account-plan-state","describe-availability-zones","describe-instance-types","describe-instance-type-offerings"]


class TrialProbeTests(unittest.TestCase):
    def run_probe(self,*responses,identity=IDENTITY):
        responses=(identity,)+responses
        calls=[]
        def fake(*args):
            calls.append(args)
            return responses[len(calls)-1]
        r=probe.evaluate(REGION,call=fake,now=NOW)
        return r,calls

    def test_free_plan_with_two_zone_offerings_is_metadata_only(self):
        r,calls=self.run_probe(PLAN,ZONES,TYPES,OFFERINGS)
        self.assertEqual(r["status"],"TRIAL_METADATA_CHECK_PASSED")
        self.assertEqual(r["available_standard_az_count"],3)
        self.assertEqual(r["candidate_instance_types"],[{"instance_type":"t3.micro","vcpu":2,
                         "memory_mib":1024,"offered_in_available_az_count":2}])
        self.assertEqual([c[2] for c in calls],OPERATIONS)
        self.assertEqual(calls[0][0],"us-east-1")
        self.assertEqual(calls[1][0],"us-east-1")
        self.assertTrue(all(c[0]==REGION for c in calls[2:]))
        self.assertNotIn("123456789012",json.dumps(r))
        for key in ("resource_creation_attempted","cost_or_capacity_guaranteed","write_permissions_verified",
                    "fault_domains_observed","external_pilot_accepted","production_acceptance"):
            self.assertIs(r[key],False)

    def test_paid_expired_depleted_or_not_started_stops_before_ec2(self):
        for overrides in ({"plan":"PAID"},{"status":"EXPIRED"},{"status":"NOT_STARTED"},{"credits":0},
                          {"expires":"2026-12-27T12:00:00Z"}):
            with self.subTest(overrides=overrides):
                r,calls=self.run_probe(PLAN|overrides)
                self.assertEqual(len(calls),2)
                self.assertEqual(r["status"],"BLOCKED")

    def test_root_static_user_or_unexpected_principal_blocks_before_billing(self):
        for arn in ("arn:aws:iam::123456789012:root",
                    "arn:aws:iam::123456789012:user/longlived",
                    "arn:aws:sts::123456789012:federated-user/session"):
            with self.subTest(arn=arn):
                r,calls=self.run_probe(identity={"arn":arn})
                self.assertEqual(len(calls),1)
                self.assertEqual(r["blocker"],"approved_temporary_assumed_role_required")
                self.assertIsNone(r["trial"])
                self.assertNotIn(arn,json.dumps(r))

    def test_wrong_type_or_nonfinite_plan_metadata_rejected(self):
        for raw in (PLAN|{"credits":True},PLAN|{"credits":float("nan")},PLAN|{"currency":"EUR"},
                    PLAN|{"expires":"2027-06-28"},PLAN|{"accountId":"unexpected"}):
            with self.subTest(raw=raw),self.assertRaises(probe.PreflightError):
                self.run_probe(raw)

    def test_one_zone_blocks_and_duplicate_wrong_region_rejected(self):
        r,calls=self.run_probe(PLAN,ZONES[:1])
        self.assertEqual(len(calls),3)
        self.assertEqual(r["status"],"BLOCKED")
        for invalid in ([ZONES[0],ZONES[0]],[ZONES[0]|{"region":"us-east-1"}],
                        [ZONES[0]|{"type":"local-zone"}]):
            with self.subTest(invalid=invalid),self.assertRaises(probe.PreflightError):
                self.run_probe(PLAN,invalid)

    def test_architecture_and_zone_offering_not_inferred(self):
        r,calls=self.run_probe(PLAN,ZONES,[TYPES[0]|{"architectures":["arm64"]}])
        self.assertEqual(len(calls),4)
        self.assertEqual(r["status"],"BLOCKED")
        r,calls=self.run_probe(PLAN,ZONES,TYPES,OFFERINGS[:1])
        self.assertEqual(r["status"],"BLOCKED")
        with self.assertRaises(probe.PreflightError):
            self.run_probe(PLAN,ZONES,TYPES,[{"type":"not-authorized","zone":"use2-az1"}])

    def test_fixed_cli_read_requests_and_no_secret_output(self):
        p=subprocess.CompletedProcess([],0,stdout=json.dumps(PLAN).encode(),stderr=b"synthetic private diagnostic")
        with patch("admin.aws_trial_preflight.subprocess.run",return_value=p) as run:
            self.assertEqual(probe.cli("us-east-1","freetier","get-account-plan-state",probe.PLAN_QUERY),PLAN)
        args=run.call_args.args[0]
        self.assertEqual(args[:3],["aws","freetier","get-account-plan-state"])
        self.assertIn("https://freetier.us-east-1.api.aws",args)
        self.assertIs(run.call_args.kwargs.get("shell",False),False)
        self.assertIn("--no-cli-pager",args)
        with patch("admin.aws_trial_preflight.subprocess.run") as run:
            with self.assertRaises(probe.PreflightError):
                probe.cli(REGION,"ec2","run-instances",probe.TYPE_QUERY)
            run.assert_not_called()
            for operation,query,extra in (
                ("describe-availability-zones",probe.ZONE_QUERY,("--endpoint-url","https://untrusted.invalid")),
                ("describe-instance-types",probe.TYPE_QUERY,("--no-verify-ssl",)),
                ("describe-instance-type-offerings",probe.OFFER_QUERY,
                 ("--location-type","availability-zone-id","--filters","Name=instance-type,Values=t3.micro,---")),
                ("describe-instance-type-offerings",probe.OFFER_QUERY,
                 ("--location-type","availability-zone-id","--filters","Name=instance-type,Values=t3.micro,t3.micro")),
            ):
                with self.subTest(operation=operation),self.assertRaises(probe.PreflightError):
                    probe.cli(REGION,"ec2",operation,query,extra)
            run.assert_not_called()


if __name__=="__main__":
    unittest.main()
