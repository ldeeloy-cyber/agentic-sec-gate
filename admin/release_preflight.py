"""Read-only repository metadata qualification, not a release authority.

The operator must authenticate the captured GitHub API responses and their
independent SHA-256 pin. No credential, GitHub mutation, external pilot
acceptance, cryptographic package attestation validation or publishing occurs.
"""
import argparse
from datetime import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

from integrations.provenance.verify import bounded_read, decode, digest, require

ACTIONS_APP=15368
CODEQL_APP=57789
WORKFLOW_PATH=".github/workflows/agentic-sec-gate.yml"
MANDATORY=frozenset({"tests (3.10)","tests (3.11)","tests (3.12)","tests (3.13)",
    "package","security-gate","runtime-boundary","trusted-blob-scan",
    "community-integrations","conjur-integration","local-model-security"})
EXTRA=frozenset({"redteam-integrations (garak)","redteam-integrations (pyrit)",
                 "indexer-integration","postgres-ha-integration","worm-integration"})
MAIN_ONLY=frozenset({"publish-sarif","attest-package"})
ALL_JOBS=MANDATORY|EXTRA|MAIN_ONLY
SHA=re.compile(r"[0-9a-f]{40}")
REPO=re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SCHEMA={"schema_version","repository","pr","ruleset","main_ref","candidate_run",
        "candidate_jobs","candidate_checks","reviews","reviews_complete","main_run","main_jobs"}
EXTERNAL_REQUIREMENTS=("independent_private_adversarial_holdout",
    "authorized_remote_siem_and_immutable_retention","independent_multi_host_failover",
    "signed_supplier_and_independent_training_provenance",
    "verify_main_package_attestation_and_security_alert_state","explicit_owner_publication_authorization")


def valid_sha(value):
    return type(value) is str and SHA.fullmatch(value) is not None


def positive_int(value):
    return type(value) is int and value>0


def exact_repo(node,repository):
    return type(node) is dict and node.get("full_name")==repository


def predicates(function,*args):
    # An absent, malformed or incomplete API response fails its gate, not the
    # entire source of diagnostic information. No exception text is exported.
    try:
        return bool(function(*args))
    except (KeyError,TypeError,ValueError,AttributeError,IndexError):
        return False


def valid_ruleset(rule,repository,expected_id):
    if not (type(rule) is dict and positive_int(rule.get("id")) and rule.get("id")==expected_id and rule.get("source")==repository
            and rule.get("target")=="branch" and rule.get("enforcement")=="active"
            and rule.get("bypass_actors")==[]
            and rule.get("conditions")=={"ref_name":{"include":["refs/heads/main"],"exclude":[]}}
            and type(rule.get("rules")) is list):
        return False
    rules=rule["rules"]
    if not all(type(x) is dict and type(x.get("type")) is str for x in rules):
        return False
    by_type={x["type"]:x for x in rules}
    if len(by_type)!=len(rules) or not {"deletion","non_fast_forward","pull_request","required_status_checks"}<=set(by_type):
        return False
    review=by_type["pull_request"]["parameters"]
    status=by_type["required_status_checks"]["parameters"]
    checks=status["required_status_checks"]
    return (positive_int(review.get("required_approving_review_count"))
            and review["required_approving_review_count"]>=1
            and all(review.get(k) is True for k in ("dismiss_stale_reviews_on_push",
                "require_last_push_approval","required_review_thread_resolution",
                "require_extra_approval_for_unattributed_changes"))
            and status.get("strict_required_status_checks_policy") is True
            and status.get("do_not_enforce_on_create") is False
            and type(checks) is list and len(checks)==len(MANDATORY)
            and all(type(x) is dict and x.get("integration_id")==ACTIONS_APP for x in checks)
            and {x["context"] for x in checks}==MANDATORY)


def valid_pr(pr,repository,number,head):
    return (type(pr) is dict and positive_int(pr.get("number")) and pr.get("number")==number and type(pr.get("draft")) is bool
            and type(pr.get("merged")) is bool and pr.get("state") in ("open","closed")
            and pr["head"].get("sha")==head and type(pr["head"].get("ref")) is str
            and pr["head"]["ref"].startswith("release/") and exact_repo(pr["head"]["repo"],repository)
            and pr["base"].get("ref")=="main" and valid_sha(pr["base"].get("sha"))
            and exact_repo(pr["base"]["repo"],repository) and positive_int(pr["user"].get("id")))


def main_sha(ref):
    if type(ref) is dict and ref.get("ref")=="refs/heads/main" and type(ref.get("object")) is dict:
        obj=ref["object"]
        if obj.get("type")=="commit" and valid_sha(obj.get("sha")):
            return obj["sha"]
    return None


def valid_run(run,repository,workflow_id,run_id,head,branch,event):
    return (type(run) is dict and positive_int(run.get("id")) and run.get("id")==run_id and positive_int(run_id)
            and exact_repo(run.get("repository"),repository) and exact_repo(run.get("head_repository"),repository)
            and positive_int(run.get("workflow_id")) and run.get("workflow_id")==workflow_id and run.get("path")==WORKFLOW_PATH
            and run.get("head_sha")==head and run.get("head_branch")==branch and run.get("event")==event
            and run.get("status")=="completed" and run.get("conclusion")=="success"
            and positive_int(run.get("check_suite_id")))


def candidate_association(run,pr,number,head,expected_base):
    associated=run.get("pull_requests")
    if type(associated) is not list:
        return False
    matches=[x for x in associated if type(x) is dict and x.get("number")==number]
    return (len(matches)==1 and matches[0]["head"].get("sha")==head
            and matches[0]["head"].get("ref")==pr["head"]["ref"]
            and matches[0]["base"].get("ref")=="main" and matches[0]["base"].get("sha")==expected_base
            and matches[0]["head"]["repo"].get("id")==pr["head"]["repo"].get("id")
            and matches[0]["base"]["repo"].get("id")==pr["base"]["repo"].get("id"))


def valid_jobs(payload,run_id,head,skip):
    if type(payload) is not dict or type(payload.get("jobs")) is not list:
        return False
    rows=payload["jobs"]
    if type(payload.get("total_count")) is not int or payload["total_count"]!=len(rows) or len(rows)!=len(ALL_JOBS):
        return False
    if not all(type(x) is dict and type(x.get("name")) is str and positive_int(x.get("id"))
                and x.get("run_id")==run_id and x.get("head_sha")==head and x.get("status")=="completed"
                and x.get("workflow_name")=="agentic-sec-gate" for x in rows):
        return False
    names={x["name"] for x in rows}
    return (len({x["id"] for x in rows})==len(rows) and names==ALL_JOBS
            and all(x.get("conclusion")==("skipped" if x["name"] in skip else "success") for x in rows))


def complete_checks(payload):
    if type(payload) is not dict or type(payload.get("check_runs")) is not list:
        return None
    rows=payload["check_runs"]
    if type(payload.get("total_count")) is not int or payload["total_count"]!=len(rows) or len(rows)>1000:
        return None
    if not all(type(x) is dict and positive_int(x.get("id")) and type(x.get("name")) is str
                and type(x.get("app")) is dict and type(x.get("check_suite")) is dict for x in rows):
        return None
    return rows if len({x["id"] for x in rows})==len(rows) else None


def valid_bound_checks(payload,suite,head):
    rows=complete_checks(payload)
    if rows is None:
        return False
    for name in MANDATORY:
        matches=[x for x in rows if x["name"]==name and x["check_suite"].get("id")==suite
                 and x["app"].get("id")==ACTIONS_APP]
        if len(matches)!=1 or not (matches[0].get("status")=="completed"
                and matches[0].get("conclusion")=="success" and matches[0].get("head_sha")==head):
            return False
    return True


def valid_codeql(payload,head):
    rows=complete_checks(payload)
    if rows is None:
        return False
    # The security app's summary check is distinct from an Analyze job
    # successfully running. One failed/incomplete summary still blocks.
    relevant=[x for x in rows if x["name"]=="CodeQL" and x["app"].get("id")==CODEQL_APP
              and x["app"].get("slug")=="github-advanced-security" and x.get("head_sha")==head]
    return bool(relevant) and all(x.get("status")=="completed" and x.get("conclusion")=="success" for x in relevant)


def approval_count(reviews,complete,author_id,head,reviewer_ids):
    if complete is not True or type(reviews) is not list or len(reviews)>1000:
        return 0,False
    latest={}
    seen=set()
    for item in reviews:
        if type(item) is not dict or not positive_int(item.get("id")) or item["id"] in seen:
            return 0,False
        seen.add(item["id"])
        user=item.get("user")
        state=item.get("state")
        if type(user) is not dict or not positive_int(user.get("id")):
            return 0,False
        if state=="COMMENTED" or state=="PENDING":
            continue
        if state not in ("APPROVED","CHANGES_REQUESTED","DISMISSED") or not valid_sha(item.get("commit_id")):
            return 0,False
        stamp=item.get("submitted_at")
        if type(stamp) is not str or not stamp.endswith("Z"):
            return 0,False
        version=(datetime.fromisoformat(stamp[:-1]+"+00:00"),item["id"])
        uid=user["id"]
        if uid not in latest or version>latest[uid][0]:
            latest[uid]=(version,item)
    unresolved=any(item["state"]=="CHANGES_REQUESTED" for _,item in latest.values())
    count=sum(item["state"]=="APPROVED" and uid!=author_id and uid in reviewer_ids
              and item["user"].get("type")=="User" and item.get("commit_id")==head
              and item.get("author_association") in ("OWNER","MEMBER","COLLABORATOR")
              for uid,(_,item) in latest.items())
    return count,not unresolved


def evaluate(snapshot,*,repository,number,head,expected_base,workflow_id,ruleset_id,candidate_run_id,reviewer_ids=()):
    require(type(snapshot) is dict and set(snapshot)==SCHEMA
            and type(snapshot.get("schema_version")) is int and snapshot["schema_version"]==1
            and type(repository) is str and REPO.fullmatch(repository)
            and snapshot.get("repository")==repository and positive_int(number)
            and valid_sha(head) and valid_sha(expected_base) and positive_int(workflow_id)
            and positive_int(ruleset_id) and positive_int(candidate_run_id)
            and type(reviewer_ids) in (tuple,list) and all(positive_int(x) for x in reviewer_ids)
            and len(set(reviewer_ids))==len(reviewer_ids),"Invalid preflight identity or snapshot")
    pr=snapshot["pr"];rule=snapshot["ruleset"];run=snapshot["candidate_run"];main=main_sha(snapshot["main_ref"])
    pr_ok=predicates(valid_pr,pr,repository,number,head)
    rule_ok=predicates(valid_ruleset,rule,repository,ruleset_id)
    candidate_ok=pr_ok and predicates(valid_run,run,repository,workflow_id,candidate_run_id,head,pr["head"]["ref"],"pull_request")
    candidate_ok=candidate_ok and predicates(candidate_association,run,pr,number,head,expected_base)
    run_jobs=candidate_ok and predicates(valid_jobs,snapshot["candidate_jobs"],candidate_run_id,head,MAIN_ONLY)
    bound=candidate_ok and predicates(valid_bound_checks,snapshot["candidate_checks"],run["check_suite_id"],head)
    codeql=predicates(valid_codeql,snapshot["candidate_checks"],head)
    count=0;clear=False
    if pr_ok:
        try:
            count,clear=approval_count(snapshot["reviews"],snapshot["reviews_complete"],pr["user"]["id"],head,set(reviewer_ids))
        except (ValueError,TypeError,KeyError,AttributeError):
            count,clear=0,False
    required=1
    if rule_ok:
        required=next(x["parameters"]["required_approving_review_count"] for x in rule["rules"] if x["type"]=="pull_request")
    review=rule_ok and count>=required and clear
    # An open PR must still be based on the approved current main. A merged
    # PR's historical candidate base comes from the pinned PR run, not a
    # potentially advanced base ref. The final merged commit needs its own CI.
    base_ok=pr_ok and ((pr["state"]=="open" and pr["base"]["sha"]==expected_base==main)
                      or (pr["state"]=="closed" and pr["merged"] is True))
    merged=(pr_ok and pr["state"]=="closed" and pr["merged"] is True and pr["draft"] is False and main is not None
        and pr.get("merge_commit_sha")==main and type(pr.get("merged_at")) is str)
    main_run=snapshot["main_run"]
    main_ok=merged and type(main_run) is dict and predicates(valid_run,main_run,repository,workflow_id,
        main_run.get("id"),main,"main","push")
    main_jobs=main_ok and predicates(valid_jobs,snapshot["main_jobs"],main_run["id"],main,{"trusted-blob-scan"})
    checks={"candidate_identity_and_base":bool(base_ok),"protected_main_ruleset":bool(rule_ok),
            "exact_candidate_pr_ci":bool(run_jobs),"eleven_checks_bound_to_pr_suite":bool(bound),
            "separate_codeql_summary":bool(codeql),"current_configured_human_review":bool(review),
            "not_draft":bool(pr_ok and pr["draft"] is False),"reviewed_merge_on_current_main":bool(merged and review),
            "exact_main_push_ci_including_sarif_attestation":bool(main_jobs)}
    blocked=[k for k,v in checks.items() if not v]
    return {"schema_version":1,"status":"BLOCKED" if blocked else "REPOSITORY_METADATA_PREFLIGHT_PASSED",
            "repository":repository,"pr_number":number,"candidate_sha":head,"candidate_base_sha":expected_base,
            "candidate_run_id":candidate_run_id,"main_sha":main,"ruleset_id":ruleset_id,
            "configured_exact_human_approvals":count,"required_approvals":required,
            "checks":checks,"blocked_checks":blocked,"external_qualification_required":list(EXTERNAL_REQUIREMENTS),
            "snapshot_authority":"operator-must-authenticate-out-of-band",
            "reviewer_independence_verified":False,"package_attestation_cryptographically_verified":False,
            "production_acceptance":False,"release_acceptance":False,"publication_authorized":False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot",type=Path,required=True)
    for arg in ("snapshot-sha256","repository","head","candidate-base"):
        parser.add_argument("--"+arg,required=True)
    for arg in ("pr-number","workflow-id","ruleset-id","candidate-run-id"):
        parser.add_argument("--"+arg,type=int,required=True)
    parser.add_argument("--authorized-reviewer-id",type=int,action="append",default=[])
    a=parser.parse_args(argv)
    try:
        raw=bounded_read(a.snapshot,4_000_000)
        require(hashlib.sha256(raw).hexdigest()==digest(a.snapshot_sha256),"Snapshot pin mismatch")
        result=evaluate(decode(raw),repository=a.repository,number=a.pr_number,head=a.head,
                        expected_base=a.candidate_base,workflow_id=a.workflow_id,ruleset_id=a.ruleset_id,
                        candidate_run_id=a.candidate_run_id,reviewer_ids=a.authorized_reviewer_id)
        result["snapshot_sha256"]=a.snapshot_sha256
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0 if result["status"]=="REPOSITORY_METADATA_PREFLIGHT_PASSED" else 3
    except Exception:
        print("Repository preflight input invalid; no release/publication approval granted.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
