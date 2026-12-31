"""Offline estimates: no AWS API, credentials or resource creation."""
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from admin import aws_lab_budget as budget

NOW = datetime(2026,12,29,12,tzinfo=timezone.utc)
PLAN = {"region":"us-east-2", "cycles":2, "usage":dict(budget.LIMITS)}
METADATA = {"schema_version":1,"scope":"authenticated-read-only-metadata",
            "status":"TRIAL_METADATA_CHECK_PASSED","region":"us-east-2",
            "resource_creation_attempted":False,
            "trial":{"plan":"FREE","status":"ACTIVE","credits_usd":100,
                     "free_active_with_positive_credits":True,"expires_utc":"2027-06-29T00:00:00+00:00"},
            "candidate_instance_types":[{"instance_type":name,"memory_mib":mem,
                                            "offered_in_available_az_count":2}
                                        for name,mem in (("t3.small",2048),("m7i-flex.large",8192))]}


class LabBudgetTests(unittest.TestCase):
    def test_full_two_cycle_envelope(self):
        report = budget.evaluate(PLAN, METADATA, NOW)
        self.assertEqual(report["estimated_reservation_usd"],"4.37")
        self.assertEqual(report["listed_usage_usd_per_cycle"],"1.19")
        self.assertEqual(report["operational_cap_usd"],"10.00")
        for key in ("live_metadata_authenticated","billing_enforced","resource_creation_authorized",
                    "resource_creation_attempted","external_pilot_accepted","production_acceptance"):
            self.assertIs(report[key],False)
        self.assertNotIn('"credits_usd"',json.dumps(report))
        self.assertEqual(len(report["plan_sha256"]),64)

    def test_disk_floor_scales_with_aggregate_hours(self):
        for gib_hours in (128,255):
            with self.assertRaises(budget.BudgetError):
                budget.evaluate(PLAN|{"usage":PLAN["usage"]|{"gp3_gib_hours":gib_hours}},METADATA,NOW)
        report=budget.evaluate(PLAN|{"usage":PLAN["usage"]|{"gp3_gib_hours":256}},METADATA,NOW)
        self.assertEqual(report["status"],"OFFLINE_ESTIMATE_WITHIN_CAP")

    def test_one_cycle(self):
        report=budget.evaluate(PLAN|{"cycles":1},METADATA,NOW)
        self.assertEqual(report["estimated_reservation_usd"],"2.19")

    def test_each_limit_excess_and_invalid_numeric_rejected(self):
        for key, limit in budget.LIMITS.items():
            for value in (limit+1, -1, True, 1.5, "1", float("nan")):
                with self.subTest(key=key,value=value):
                    plan=deepcopy(PLAN)
                    plan["usage"][key]=value
                    with self.assertRaises(budget.BudgetError):
                        budget.evaluate(plan,METADATA,NOW)

    def test_missing_or_unknown_usage_and_region_rejected(self):
        for usage in ({}, PLAN["usage"]|{"nat_gateway_hours":1},
                      {k:v for k,v in PLAN["usage"].items() if k!="gp3_gib_hours"}):
            with self.assertRaises(budget.BudgetError):
                budget.evaluate(PLAN|{"usage":usage},METADATA,NOW)
        for plan in (PLAN|{"region":"us-east-1"},PLAN|{"cycles":3},PLAN|{"cycles":True},
                     PLAN|{"paid_plan":True}):
            with self.assertRaises(budget.BudgetError):
                budget.evaluate(plan,METADATA,NOW)

    def test_paid_expired_insufficient_or_unvalidated_metadata_rejected(self):
        for changes in ({"plan":"PAID"},{"status":"EXPIRED"},{"credits_usd":9.99},
                        {"credits_usd":float("nan")},{"credits_usd":float("inf")},
                        {"credits_usd":True},{"expires_utc":"2026-12-30T04:00:00Z"},
                        {"free_active_with_positive_credits":False}):
            with self.subTest(changes=changes), self.assertRaises(budget.BudgetError):
                budget.evaluate(PLAN,METADATA|{"trial":METADATA["trial"]|changes},NOW)
        with self.assertRaises(budget.BudgetError):
            budget.evaluate(PLAN,METADATA|{"status":"BLOCKED"},NOW)

    def test_eligibility_and_two_domains_required(self):
        for offered in ([], METADATA["candidate_instance_types"][:1],
                        [METADATA["candidate_instance_types"][0],
                         METADATA["candidate_instance_types"][1]|{"offered_in_available_az_count":1}],
                        [METADATA["candidate_instance_types"][0],
                         METADATA["candidate_instance_types"][1]|{"memory_mib":4096}]):
            with self.assertRaises(budget.BudgetError):
                budget.evaluate(PLAN,METADATA|{"candidate_instance_types":offered},NOW)

    def test_quote_expiry_and_partial_zero_compute(self):
        with self.assertRaises(budget.BudgetError):
            budget.evaluate(PLAN,METADATA,budget.QUOTE_VALID_UNTIL)
        with self.assertRaises(budget.BudgetError):
            budget.evaluate(PLAN|{"usage":PLAN["usage"]|{"ha_t3_small_hours":0}},METADATA,NOW)

    def test_plan_digest_changes_with_usage(self):
        a=budget.evaluate(PLAN,METADATA,NOW)["plan_sha256"]
        b=budget.evaluate(PLAN|{"usage":PLAN["usage"]|{"public_ipv4_hours":0}},METADATA,NOW)["plan_sha256"]
        self.assertNotEqual(a,b)

    def test_overall_cap_independent_of_usage_limits(self):
        with patch.dict(budget.RATES,{"ha_t3_small_hours":budget.Decimal("100")}):
            with self.assertRaises(budget.BudgetError):
                budget.evaluate(PLAN,METADATA,NOW)

    def test_no_duplicate_json_keys_or_large_inputs(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"input.json"
            p.write_text('{"cycles":1,"cycles":2}',encoding="utf-8")
            with self.assertRaises(budget.BudgetError):
                budget.load_json(p)
            p.write_bytes(b" " * 65537)
            with self.assertRaises(budget.BudgetError):
                budget.load_json(p)

    def test_boolean_schema_version_and_unapproved_scope(self):
        for changes in ({"schema_version":True},{"scope":"operator-asserted"},
                        {"resource_creation_attempted":True}):
            with self.subTest(changes=changes), self.assertRaises(budget.BudgetError):
                budget.evaluate(PLAN,METADATA|changes,NOW)
