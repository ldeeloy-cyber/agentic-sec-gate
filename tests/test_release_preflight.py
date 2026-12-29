"""Synthetic repository metadata never constitutes real approval."""
import copy
import hashlib
import io
import json
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import tempfile
import unittest

from admin import release_preflight as gate

REPO="example/test"
HEAD="a"*40
BASE="b"*40
MAIN="c"*40
BRANCH="release/test-candidate"
PARAMS=dict(repository=REPO,number=27,head=HEAD,expected_base=BASE,
            workflow_id=123,ruleset_id=99,candidate_run_id=501,reviewer_ids=[200])


def jobs(run,head,skip):
    rows=[dict(id=1000+i,run_id=run,head_sha=head,workflow_name="agentic-sec-gate",
               name=name,status="completed",conclusion="skipped" if name in skip else "success")
          for i,name in enumerate(sorted(gate.ALL_JOBS))]
    return dict(total_count=len(rows),jobs=rows)


def approval(uid=200,sha=HEAD,state="APPROVED",kind="User",rid=10,stamp="2026-12-28T12:00:00Z"):
    return dict(id=rid,user=dict(id=uid,type=kind),commit_id=sha,state=state,
                author_association="COLLABORATOR",submitted_at=stamp)


def snapshot(merged=False):
    repo=dict(full_name=REPO,id=22)
    pr=dict(number=27,draft=not merged,merged=merged,state="closed" if merged else "open",
            user=dict(id=100),head=dict(sha=HEAD,ref=BRANCH,repo=repo),
            base=dict(sha=BASE,ref="main",repo=repo),
            merge_commit_sha=MAIN,merged_at="2026-12-28T13:00:00Z" if merged else None)
    rule=dict(id=99,source=REPO,target="branch",enforcement="active",bypass_actors=[],
              conditions=dict(ref_name=dict(include=["refs/heads/main"],exclude=[])),
              rules=[dict(type="deletion"),dict(type="non_fast_forward"),
                  dict(type="pull_request",parameters=dict(required_approving_review_count=1,
                       dismiss_stale_reviews_on_push=True,require_last_push_approval=True,
                       required_review_thread_resolution=True,require_extra_approval_for_unattributed_changes=True)),
                  dict(type="required_status_checks",parameters=dict(strict_required_status_checks_policy=True,
                       do_not_enforce_on_create=False,required_status_checks=[
                       dict(context=name,integration_id=gate.ACTIONS_APP) for name in sorted(gate.MANDATORY)]))])
    def run(rid,suite,sha,branch,event):
        return dict(id=rid,check_suite_id=suite,head_sha=sha,head_branch=branch,
                    repository=repo,head_repository=repo,workflow_id=123,path=gate.WORKFLOW_PATH,
                    event=event,status="completed",conclusion="success")
    candidate=run(501,601,HEAD,BRANCH,"pull_request")
    candidate["pull_requests"]=[dict(number=27,head=pr["head"],base=pr["base"])]
    checks=[dict(id=2000+i,name=name,app=dict(id=gate.ACTIONS_APP),check_suite=dict(id=601),
                 head_sha=HEAD,status="completed",conclusion="success")
            for i,name in enumerate(sorted(gate.MANDATORY))]
    checks.append(dict(id=3000,name="CodeQL",app=dict(id=gate.CODEQL_APP,slug="github-advanced-security"),
                       check_suite=dict(id=602),head_sha=HEAD,status="completed",conclusion="success"))
    checks.append(dict(id=3001,name="trusted-blob-scan",app=dict(id=gate.ACTIONS_APP),
                       check_suite=dict(id=603),head_sha=HEAD,status="completed",conclusion="skipped"))
    return dict(schema_version=1,repository=REPO,pr=pr,ruleset=rule,
                main_ref=dict(ref="refs/heads/main",object=dict(type="commit",sha=MAIN if merged else BASE)),
                candidate_run=candidate,candidate_jobs=jobs(501,HEAD,gate.MAIN_ONLY),
                candidate_checks=dict(total_count=len(checks),check_runs=checks),
                reviews=[approval()] if merged else [],reviews_complete=True,
                main_run=run(502,604,MAIN,"main","push") if merged else None,
                main_jobs=jobs(502,MAIN,{"trusted-blob-scan"}) if merged else None)


class ReleasePreflightTests(unittest.TestCase):
    def evaluate(self,data,**overrides):
        result=gate.evaluate(data,**(PARAMS|overrides))
        for key in ("production_acceptance","publication_authorized","release_acceptance",
                    "reviewer_independence_verified","package_attestation_cryptographically_verified"):
            self.assertIs(result[key],False)
        self.assertTrue(result["external_qualification_required"])
        return result

    def assert_blocked(self,data,check,**overrides):
        result=self.evaluate(data,**overrides)
        self.assertEqual(result["status"],"BLOCKED")
        self.assertIn(check,result["blocked_checks"])

    def test_green_candidate_not_ga(self):
        result=self.evaluate(snapshot())
        self.assertEqual(result["status"],"BLOCKED")
        for name in ("candidate_identity_and_base","protected_main_ruleset","exact_candidate_pr_ci",
                     "eleven_checks_bound_to_pr_suite","separate_codeql_summary"):
            self.assertIs(result["checks"][name],True)
        self.assertEqual(set(result["blocked_checks"]),{"current_configured_human_review","not_draft",
                         "reviewed_merge_on_current_main","exact_main_push_ci_including_sarif_attestation"})

    def test_codeql_distinct_from_successful_analyze_jobs(self):
        for field,value in (("conclusion","failure"),("head_sha",BASE),("app",dict(id=gate.ACTIONS_APP)),
                            ("status","in_progress")):
            with self.subTest(field=field):
                data=snapshot(True)
                rows=data["candidate_checks"]["check_runs"]
                rows[-2][field]=value
                rows.append(dict(id=4000,name="Analyze (python)",app=dict(id=gate.ACTIONS_APP),
                                 check_suite=dict(id=601),head_sha=HEAD,status="completed",conclusion="success"))
                data["candidate_checks"]["total_count"]+=1
                self.assert_blocked(data,"separate_codeql_summary")
        data=snapshot(True)
        data["candidate_checks"]["total_count"]+=1
        self.assert_blocked(data,"separate_codeql_summary")

    def test_bound_suite_checks_fail_closed(self):
        for field,value in (("conclusion","skipped"),("head_sha",BASE),("check_suite",dict(id=603)),
                            ("app",dict(id=999))):
            with self.subTest(field=field):
                data=snapshot(True)
                data["candidate_checks"]["check_runs"][0][field]=value
                self.assert_blocked(data,"eleven_checks_bound_to_pr_suite")
        data=snapshot(True)
        duplicate=copy.deepcopy(data["candidate_checks"]["check_runs"][0])
        duplicate["id"]=4001
        data["candidate_checks"]["check_runs"].append(duplicate)
        data["candidate_checks"]["total_count"]+=1
        self.assert_blocked(data,"eleven_checks_bound_to_pr_suite")

    def test_candidate_identity_and_job_integrity(self):
        for field,value in (("event","push"),("head_sha",BASE),("workflow_id",999),("conclusion","failure")):
            with self.subTest(field=field):
                data=snapshot(True)
                data["candidate_run"][field]=value
                self.assert_blocked(data,"exact_candidate_pr_ci")
        data=snapshot(True)
        data["candidate_run"]["pull_requests"]=[]
        self.assert_blocked(data,"exact_candidate_pr_ci")
        data=snapshot(True)
        data["candidate_jobs"]["jobs"][0]["name"]=data["candidate_jobs"]["jobs"][1]["name"]
        self.assert_blocked(data,"exact_candidate_pr_ci")
        data=snapshot()
        data["main_ref"]["object"]["sha"]=MAIN
        self.assert_blocked(data,"candidate_identity_and_base")

    def test_active_ruleset_not_weakened(self):
        for field,value in (("enforcement","disabled"),("bypass_actors",[dict(actor_id=100)]),
                            ("conditions",dict(ref_name=dict(include=["refs/heads/release/*"],exclude=[])))):
            with self.subTest(field=field):
                data=snapshot(True)
                data["ruleset"][field]=value
                self.assert_blocked(data,"protected_main_ruleset")
        for field,value in (("required_approving_review_count",0),("dismiss_stale_reviews_on_push",False),
                            ("require_last_push_approval",False),("required_review_thread_resolution",False),
                            ("require_extra_approval_for_unattributed_changes",False)):
            with self.subTest(field=field):
                data=snapshot(True)
                data["ruleset"]["rules"][2]["parameters"][field]=value
                self.assert_blocked(data,"protected_main_ruleset")
        data=snapshot(True)
        data["ruleset"]["rules"][3]["parameters"]["required_status_checks"][0]["integration_id"]=999
        self.assert_blocked(data,"protected_main_ruleset")

    def test_only_current_configured_human_approval(self):
        for review in (approval(uid=100),approval(uid=201),approval(sha=BASE),approval(kind="Bot"),
                       approval(state="COMMENTED"),approval(state="DISMISSED")):
            with self.subTest(review=review):
                data=snapshot(True)
                data["reviews"]=[review]
                self.assert_blocked(data,"current_configured_human_review")
        data=snapshot(True)
        self.assert_blocked(data,"current_configured_human_review",reviewer_ids=[])
        data["reviews_complete"]=False
        self.assert_blocked(data,"current_configured_human_review")
        data=snapshot(True)
        data["reviews"].append(approval(rid=11,state="CHANGES_REQUESTED",stamp="2026-12-28T12:05:00Z"))
        self.assert_blocked(data,"current_configured_human_review")
        data=snapshot(True)
        data["reviews"].append(approval(rid=11,state="COMMENTED",stamp="2026-12-28T12:05:00Z"))
        self.assertEqual(self.evaluate(data)["configured_exact_human_approvals"],1)

    def test_merged_exact_main_ci_still_not_release(self):
        data=snapshot(True)
        self.assertEqual(self.evaluate(data)["status"],"REPOSITORY_METADATA_PREFLIGHT_PASSED")
        for field,value in (("event","schedule"),("head_sha",HEAD),("head_branch",BRANCH)):
            with self.subTest(field=field):
                data=snapshot(True)
                data["main_run"][field]=value
                self.assert_blocked(data,"exact_main_push_ci_including_sarif_attestation")
        data=snapshot(True)
        for job in data["main_jobs"]["jobs"]:
            if job["name"]=="attest-package":
                job["conclusion"]="skipped"
        self.assert_blocked(data,"exact_main_push_ci_including_sarif_attestation")
        data=snapshot(True)
        data["main_ref"]["object"]["sha"]=HEAD
        self.assert_blocked(data,"reviewed_merge_on_current_main")

    def test_cli_exact_snapshot_digest(self):
        raw=json.dumps(snapshot()).encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"snapshot.json"
            path.write_bytes(raw)
            args=["--snapshot",str(path),"--snapshot-sha256",hashlib.sha256(raw).hexdigest(),
                  "--repository",REPO,"--head",HEAD,"--candidate-base",BASE,"--pr-number","27",
                  "--workflow-id","123","--ruleset-id","99","--candidate-run-id","501"]
            with redirect_stdout(io.StringIO()) as result,redirect_stderr(io.StringIO()):
                self.assertEqual(gate.main(args),3)
            self.assertEqual(json.loads(result.getvalue())["status"],"BLOCKED")
            path.write_bytes(raw+b" ")
            with redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
                self.assertEqual(gate.main(args),2)


if __name__=="__main__":
    unittest.main()
