"""Candidate CI dependency upgrades retain the workflow's trust boundaries."""
from pathlib import Path
import unittest

import yaml

ROOT=Path(__file__).resolve().parents[1]
PINS={
    "actions/checkout":"3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-python":"6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "actions/upload-artifact":"cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact":"9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "github/codeql-action/upload-sarif":"536ab0cf61cdc964bbc218ac93b5274e7c297b2c",
}


class WorkflowDependencyTests(unittest.TestCase):
    def setUp(self):
        self.workflow=yaml.safe_load((ROOT/".github/workflows/agentic-sec-gate.yml").read_text(encoding="utf-8"))
        self.steps=[step for job in self.workflow["jobs"].values() for step in job.get("steps",[])
                    if "uses" in step]

    def test_exact_pins_and_no_checkout_credential_persistence(self):
        observed=set()
        for step in self.steps:
            action,_,sha=step["uses"].partition("@")
            if action not in PINS:continue
            observed.add(action)
            self.assertEqual(sha,PINS[action],action)
            if action=="actions/checkout":
                self.assertIs(step["with"]["persist-credentials"],False)
                self.assertIs(step["with"]["allow-unsafe-pr-checkout"],False)
        self.assertEqual(observed,set(PINS))

    def test_artifact_archive_no_overwrite_and_digest_mismatch_fails(self):
        for step in self.steps:
            action,_,_=step["uses"].partition("@")
            if action=="actions/upload-artifact":
                self.assertIs(step["with"]["archive"],True)
                self.assertIs(step["with"]["overwrite"],False)
            elif action=="actions/download-artifact":
                self.assertEqual(step["with"]["digest-mismatch"],"error")

    def test_permissions_main_only_and_coverage_pin(self):
        events=self.workflow.get("on",self.workflow.get(True))
        self.assertNotIn("pull_request_target",events)
        self.assertNotIn("workflow_run",events)
        self.assertEqual(self.workflow["permissions"],{"contents":"read"})
        for name in ("publish-sarif","attest-package"):
            condition=self.workflow["jobs"][name]["if"]
            self.assertIn("github.event_name == 'push'",condition)
            self.assertIn("github.ref == 'refs/heads/main'",condition)
        self.assertIn("coverage==7.16.2",(ROOT/"requirements-build.txt").read_text().splitlines())
