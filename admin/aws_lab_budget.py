"""Offline, bounded AWS Free Plan laboratory cost estimate.

This calculator is deliberately non-mutating. An estimate is NOT spend
enforcement, service eligibility, authority, capacity, or acceptance evidence.
The fixed rate snapshot is specific to the December 2026 Ohio pilot.
"""
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_CEILING
import hashlib
import json
from pathlib import Path
import sys

REGION = "us-east-2"
QUOTE_VALID_UNTIL = datetime(2027, 1, 1, 3, tzinfo=timezone.utc)
USD_CAP = Decimal("10")
CENT = Decimal("0.01")
# Effective 2026-12-01 catalog rates for Linux shared on-demand, Ohio:
# EBS gp3 (single AZ, baseline IOPS/throughput), S3 Standard, Tier1/2.
# Inter-AZ/public IPv4 rates and outbound allowance reserve are separate.
# Bound *aggregate usage per complete cycle*, including replacement/cleanup.
LIMITS = {
    "ha_t3_small_hours": 6,
    "siem_m7i_flex_large_hours": 4,
    "gp3_gib_hours": 3072,
    "public_ipv4_hours": 10,
    "inter_az_gb": 4,
    "internet_out_gb": 2,
    "s3_standard_gb_months": 1,
    "s3_tier1_requests": 1000,
    "s3_tier2_requests": 2000,
}
RATES = {
    "ha_t3_small_hours": Decimal("0.0208"),
    "siem_m7i_flex_large_hours": Decimal("0.09576"),
    "gp3_gib_hours": Decimal("0.08") / Decimal("730"),
    "public_ipv4_hours": Decimal("0.005"),
    "inter_az_gb": Decimal("0.02"),
    "internet_out_gb": Decimal("0.09"),
    "s3_standard_gb_months": Decimal("0.023"),
    "s3_tier1_requests": Decimal("0.000005"),
    "s3_tier2_requests": Decimal("0.0000004"),
}
# Additional unallocated contingency: not an AWS price or a guaranteed ceiling.
RESERVE = Decimal("1")


class BudgetError(ValueError):
    pass


def require(condition):
    if not condition:
        raise BudgetError("invalid, incomplete, expired or over-limit lab estimate")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def load_json(path):
    with Path(path).open("rb") as stream:
        data = stream.read(65537)
    require(0 < len(data) <= 65536)
    return json.loads(data, object_pairs_hook=unique)


def money(value):
    return str(value.quantize(CENT, rounding=ROUND_CEILING))


def evaluate(plan, metadata, now=None):
    """Evaluate private plan and existing read-only trial report.

    Inputs are operator-supplied, not independently authenticated. Re-run the
    original metadata check immediately before every actual lab stage.
    """
    now = now if now is not None else datetime.now(timezone.utc)
    require(isinstance(now, datetime) and now.tzinfo is not None
            and datetime(2026,12,29,tzinfo=timezone.utc) <= now < QUOTE_VALID_UNTIL)
    require(type(plan) is dict and set(plan) == {"region", "cycles", "usage"}
            and plan["region"] == REGION and type(plan["cycles"]) is int
            and 1 <= plan["cycles"] <= 2)
    usage = plan["usage"]
    require(type(usage) is dict and set(usage) == set(LIMITS))
    require(all(type(usage[k]) is int and 0 <= usage[k] <= cap
                for k, cap in LIMITS.items()))
    # Both compute, storage and requests must be accounted for. A zero input
    # can be valid for network or IPv4, but not the complete planned topology.
    require(usage["ha_t3_small_hours"] >= 3
            and usage["siem_m7i_flex_large_hours"] >= 2
            and usage["gp3_gib_hours"] >= (usage["ha_t3_small_hours"] * 16
                                          + usage["siem_m7i_flex_large_hours"] * 40)
            and usage["s3_standard_gb_months"] >= 1
            and usage["s3_tier1_requests"] >= 1
            and usage["s3_tier2_requests"] >= 1)
    require(type(metadata) is dict
            and type(metadata.get("schema_version")) is int
            and metadata["schema_version"] == 1
            and metadata.get("scope") == "authenticated-read-only-metadata"
            and metadata.get("status") == "TRIAL_METADATA_CHECK_PASSED"
            and metadata.get("region") == REGION
            and metadata.get("resource_creation_attempted") is False)
    trial = metadata.get("trial")
    require(type(trial) is dict and trial.get("plan") == "FREE"
            and trial.get("status") == "ACTIVE"
            and trial.get("free_active_with_positive_credits") is True
            and type(trial.get("credits_usd")) in (int, float)
            and type(trial.get("expires_utc")) is str)
    expires = datetime.fromisoformat(trial["expires_utc"].replace("Z", "+00:00"))
    require(expires.tzinfo is not None and expires >= now + timedelta(hours=72))
    offered = metadata.get("candidate_instance_types")
    require(type(offered) is list
            and all(type(row) is dict for row in offered))
    for name, mem in (("t3.small",2048),("m7i-flex.large",8192)):
        matching = [row for row in offered if row.get("instance_type") == name]
        require(len(matching) == 1 and type(matching[0].get("offered_in_available_az_count")) is int
                and matching[0]["offered_in_available_az_count"] >= 2
                and type(matching[0].get("memory_mib")) is int
                and matching[0]["memory_mib"] >= mem)
    subtotal = sum((RATES[k] * usage[k] for k in LIMITS), Decimal(0))
    reserve_total = (subtotal + RESERVE) * plan["cycles"]
    credits = Decimal(str(trial["credits_usd"]))
    require(credits.is_finite() and credits >= USD_CAP and reserve_total <= USD_CAP)
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":"),
                                      allow_nan=False).encode()).hexdigest()
    return {
        "schema_version": 1, "status": "OFFLINE_ESTIMATE_WITHIN_CAP",
        "region": REGION, "plan_sha256": digest, "cycles": plan["cycles"],
        "listed_usage_usd_per_cycle": money(subtotal),
        "contingency_usd_per_cycle": money(RESERVE),
        "estimated_reservation_usd": money(reserve_total),
        "operational_cap_usd": money(USD_CAP),
        "rate_snapshot_valid_until_utc": QUOTE_VALID_UNTIL.isoformat(),
        "live_metadata_authenticated": False, "billing_enforced": False,
        "resource_creation_authorized": False, "resource_creation_attempted": False,
        "external_pilot_accepted": False, "production_acceptance": False,
    }


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        require(len(args) == 2)
        report = evaluate(load_json(args[0]), load_json(args[1]))
        print(json.dumps(report, sort_keys=True, allow_nan=False))
        return 0
    except (OSError, ValueError, TypeError, KeyError, ArithmeticError, OverflowError):
        print("AWS lab budget estimate blocked; no deployment authorized.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
