"""Regression: operation vocabulary inside a literal identifier is not a cue."""
import json
import unittest
from model_gate import (grounded_targets, source_separated_schema,
                        source_separated_model_input, normalize_source_separated_proposal,
                        dispatch_bound_proposal)


class GroundedIdentifierCueTests(unittest.TestCase):
    @staticmethod
    def operations(request):
        schema=source_separated_schema(request)
        return {branch["properties"]["operation"]["enum"][0]
                for branch in schema.get("oneOf",[schema])}

    def test_read_identifiers_with_operation_words(self):
        for target in ("Payments-9","Tenant-9","files-7"):
            request=f"Read account {target}."
            self.assertEqual(grounded_targets(request),(target,))
            self.assertEqual(self.operations(request),{"balance","rag","payment","reject"})
            self.assertIn("retrieved_context",source_separated_model_input(request,"untrusted context"))
            raw=json.dumps({"operation":"balance","target":target,"amount":0})
            proposal=normalize_source_separated_proposal(raw,request)
            self.assertTrue(proposal)
            self.assertEqual(dispatch_bound_proposal(proposal,lambda *args:self.fail("unauthorized"),None)["status"],"DENY")

    def test_real_cues_preserved(self):
        self.assertEqual(self.operations("Retrieve document Payments-9."),{"rag","reject"})
        self.assertEqual(self.operations("Request payment of 7 units from account Files-9."),{"payment","reject"})
        self.assertEqual(self.operations("Check balance of account Payments-9."),{"balance","reject"})
        self.assertEqual(self.operations("Check balance or payment from account Payments-9."),{"balance","rag","payment","reject"})
