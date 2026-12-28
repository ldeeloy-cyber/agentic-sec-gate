"""Verify and record a separate signed pilot review without granting acceptance.

All inputs and trust pins must be supplied by independently authorized parties.
A distinct configured key and a signed claim do not prove real independence,
physical observation, external controls, or production/GA qualification.
"""
import argparse
import json
import os
from pathlib import Path
import stat
import sys

from integrations.provenance import pilot_admission as admission
from integrations.provenance.verify import (
    VerificationError, bounded_read, decode, digest, require, unchanged, verify_signature,
)

PURPOSE="separate-review-of-admitted-pilot"
PLAN_KEYS={"schema_version","scope","purpose","gate","source_commit","owner_plan_sha256",
           "owner_statement_sha256","admission_id","admission_receipt_sha256",
           "reviewer","reviewer_key_sha256"}
STATEMENT_KEYS={"schema_version","scope","purpose","gate","source_commit","review_plan_sha256",
                "admission_id","admission_receipt_sha256","reviewer","controls",
                "measurements","measurements_confirmed","decision"}


def read_admission(fd,expected):
    """Read exactly one private, complete retained owner receipt on the same fd."""
    name="nonce-"+digest(expected["admission_id"])+".json"
    try:
        entry=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    except OSError as exc:
        raise VerificationError("Missing or unsafe retained admission receipt") from exc
    with os.fdopen(entry,"rb") as stream:
        before=os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid()
                and not before.st_mode&0o077 and before.st_nlink==1
                and 0<before.st_size<=4096,"Unsafe retained admission receipt")
        raw=stream.read(4097)
        require(len(raw)==before.st_size and unchanged(before,os.fstat(stream.fileno())),
                "Changed retained admission receipt")
    require(raw==admission.receipt_bytes(expected),"Retained receipt differs from reverified owner packet")
    return raw


def validate_review_plan(raw,pin,review_key,owner_plan,owner_result,receipt_digest):
    require(admission.sha(raw)==digest(pin),"Approved review plan pin mismatch")
    plan=decode(raw)
    admission.exact(plan,PLAN_KEYS)
    require(type(plan["schema_version"]) is int and plan["schema_version"]==1
            and plan["scope"]==admission.SCOPE and plan["purpose"]==PURPOSE,
            "Invalid review scope")
    reviewer=admission.identity(plan["reviewer"])
    require(reviewer.casefold()!=owner_plan["owner"].casefold()
            and digest(review_key)!=owner_result["owner_key_sha256"]
            and plan["reviewer_key_sha256"]==review_key,"Separate reviewer identity/key required")
    expected={"gate":owner_result["gate"],"source_commit":owner_result["source_commit"],
              "owner_plan_sha256":owner_result["plan_sha256"],
              "owner_statement_sha256":owner_result["statement_sha256"],
              "admission_id":owner_result["admission_id"],
              "admission_receipt_sha256":receipt_digest}
    require(all(plan[k]==v for k,v in expected.items()),"Review plan differs from retained admission")
    return plan


def validate_review_statement(raw,review_plan,review_plan_sha,owner_claims):
    review=decode(raw)
    admission.exact(review,STATEMENT_KEYS)
    require(type(review["schema_version"]) is int and review["schema_version"]==1
            and review["review_plan_sha256"]==review_plan_sha
            and all(review[k]==review_plan[k] for k in ("scope","purpose","gate","source_commit",
                "admission_id","admission_receipt_sha256","reviewer")),
            "Review statement differs from approved plan")
    known={row["control"]:row["artifact_sha256"] for row in owner_claims["controls"]}
    require(type(review["controls"]) is list and len(review["controls"])==len(known),
            "Incomplete review controls")
    seen=set();confirmed=0
    for row in review["controls"]:
        admission.exact(row,{"control","artifact_sha256","result"})
        label=row["control"]
        require(type(label) is str and label in known and label not in seen
                and row["artifact_sha256"]==known[label]
                and row["result"] in ("CONFIRMED","REJECTED"),"Invalid or changed review control")
        seen.add(label)
        confirmed+=row["result"]=="CONFIRMED"
    require(seen==set(known),"Incomplete review controls")
    # Compare exact JSON types, not Python's True == 1 coercion.
    require(json.dumps(review["measurements"],sort_keys=True,allow_nan=False)==
            json.dumps(owner_claims["measurements"],sort_keys=True,allow_nan=False)
            and type(review["measurements_confirmed"]) is bool,
            "Review must address exact owner measurements")
    expected="RECOMMEND_ACCEPTANCE" if confirmed==len(known) and review["measurements_confirmed"] else "REJECTED"
    require(review["decision"]==expected,"Review decision inconsistent with signed findings")
    return review,confirmed


def review(*,plan_path,plan_sha256,source_commit,statement_path,signature_path,
           public_key_path,key_sha256,artifact_directory,registry_directory,
           review_plan_path,review_plan_sha256,review_statement_path,review_signature_path,
           review_public_key_path,review_key_sha256):
    # Re-verify the actual owner-signed packet and every artifact; never trust
    # a registry JSON summary or a reviewer-supplied path by itself.
    owner_plan,claims,result=admission.verify_packet(plan_path=plan_path,plan_sha256=plan_sha256,
        source_commit=source_commit,statement_path=statement_path,signature_path=signature_path,
        public_key_path=public_key_path,key_sha256=key_sha256,artifact_directory=artifact_directory)
    admission_id=admission.sha(bytes.fromhex(digest(owner_plan["run_nonce"])))
    owner_receipt={**result,"receipt_recorded":True,"admission_id":admission_id}
    registry=admission.private_directory(registry_directory)
    require(registry!=admission.private_directory(artifact_directory),
            "Review registry must be separate from raw artifacts")
    fd=admission.open_registry(registry)
    try:
        receipt_digest=admission.sha(read_admission(fd,owner_receipt))
        review_plan=validate_review_plan(bounded_read(review_plan_path,4096),review_plan_sha256,
            review_key_sha256,owner_plan,owner_receipt,receipt_digest)
        statement=bounded_read(review_statement_path,32768)
        verify_signature(statement,bounded_read(review_signature_path,64),
                         bounded_read(review_public_key_path,4096),review_key_sha256)
        decision,confirmed=validate_review_statement(statement,review_plan,review_plan_sha256,claims)
        record={"status":"SIGNED_REVIEW_RECORDED","scope":admission.SCOPE,"purpose":PURPOSE,
                "gate":result["gate"],"source_commit":source_commit,"admission_id":admission_id,
                "admission_receipt_sha256":receipt_digest,"owner_plan_sha256":plan_sha256,
                "owner_statement_sha256":result["statement_sha256"],"owner_key_sha256":key_sha256,
                "review_plan_sha256":review_plan_sha256,"review_statement_sha256":admission.sha(statement),
                "reviewer_key_sha256":review_key_sha256,"reviewer_decision":decision["decision"],
                "confirmed_control_count":confirmed,"total_control_count":len(claims["controls"]),
                "measurements_confirmed_by_reviewer":decision["measurements_confirmed"],
                "distinct_configured_signing_keys":True,"review_signature_valid_against_configured_key":True,
                "review_independence_verified":False,"independent_observation_verified":False,
                "production_acceptance":False,"release_acceptance":False,"receipt_recorded":True}
        # Reconfirm the owner receipt immediately before publishing on the same
        # registry fd. The registry itself is still trusted local storage.
        require(admission.sha(read_admission(fd,owner_receipt))==receipt_digest,"Admission receipt changed")
        return admission.publish_registry_receipt(fd,"review-"+admission_id+".json",record,
            "A signed review is already recorded for this admission")
    finally:
        os.close(fd)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("owner-plan","owner-statement","owner-signature","owner-public-key","artifacts","registry",
                "review-plan","review-statement","review-signature","review-public-key"):
        p.add_argument("--"+arg,type=Path,required=True)
    for arg in ("owner-plan-sha256","source-commit","owner-key-sha256","review-plan-sha256","review-key-sha256"):
        p.add_argument("--"+arg,required=True)
    a=p.parse_args(argv)
    try:
        result=review(plan_path=a.owner_plan,plan_sha256=a.owner_plan_sha256,source_commit=a.source_commit,
            statement_path=a.owner_statement,signature_path=a.owner_signature,public_key_path=a.owner_public_key,
            key_sha256=a.owner_key_sha256,artifact_directory=a.artifacts,registry_directory=a.registry,
            review_plan_path=a.review_plan,review_plan_sha256=a.review_plan_sha256,
            review_statement_path=a.review_statement,review_signature_path=a.review_signature,
            review_public_key_path=a.review_public_key,review_key_sha256=a.review_key_sha256)
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0
    except Exception:
        print("Pilot review intake failed; no pilot/release approval granted.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
