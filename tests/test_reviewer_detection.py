"""Synthetic tests for evaluator mechanics, not independent detection evidence."""
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from benchmarks import reviewer_detection as review


def sample_cases():
    positives = [
        ("openai_api_key = 'synthetic_not_a_real_key_12345'\n", ".py", "AI-NHI-001"),
        ("allow_shell = True\n", ".py", "AI-AGT-002"),
        ("system_prompt = input()\n", ".py", "AI-PRM-003"),
        ('{"mcpServers":{"demo":{"url":"http://demo.invalid/mcp"}}}', ".json", "AI-MCP-004"),
        ('{"mcpServers":{"demo":{"command":"npx","args":["-y","mcp-demo"]}}}', ".json", "AI-MCP-005"),
        ("qdrant:\n  url: http://demo.invalid\n", ".yaml", "AI-RAG-006"),
        ("def run(model_output):\n    eval(model_output)\n", ".py", "AI-OUT-007"),
    ]
    cases = [{"id": f"case_{i:03}", "source": src, "suffix": suffix, "expected": [rule]}
             for i, (src, suffix, rule) in enumerate(positives, 1)]
    for i in range(8, 15):
        cases.append({"id": f"case_{i:03}", "source": f"marker = 'SYNTHETIC_ONLY_{i}'\n",
                      "suffix": ".py", "expected": []})
    return cases


def corpus(cases=None):
    raw = json.dumps({"schema_version": 1, "cases": sample_cases() if cases is None else cases}).encode()
    return raw, hashlib.sha256(raw).hexdigest()


class ReviewerDetectionTests(unittest.TestCase):
    def test_real_scanner_and_redacted_report(self):
        report = review.evaluate(*corpus())
        self.assertTrue(report["complete"])
        self.assertTrue(report["all_labels_match"], report["results"])
        self.assertEqual(report["exact_matches"], 14)
        self.assertEqual(report["micro"]["tp"], 7)
        self.assertEqual(report["micro"]["fp"], 0)
        self.assertEqual(report["micro"]["fn"], 0)
        self.assertEqual(report["micro"]["tn"], 91)
        self.assertFalse(report["authorship_verified"])
        for metrics in report["per_rule"].values():
            self.assertEqual(metrics["precision"], 1)
            self.assertEqual(metrics["recall"], 1)
        self.assertNotIn("SYNTHETIC_ONLY", json.dumps(report))
        self.assertNotIn("demo.invalid", json.dumps(report))

    def test_bad_labels_report_fp_and_fn(self):
        cases = sample_cases()
        cases[0]["expected"], cases[1]["expected"] = cases[1]["expected"], cases[0]["expected"]
        result = review.evaluate(*corpus(cases))
        self.assertFalse(result["all_labels_match"])
        self.assertEqual((result["micro"]["fp"], result["micro"]["fn"]), (2, 2))

    def test_errors_not_counted_as_clean(self):
        with patch.object(review, "scan_file", side_effect=RuntimeError("PRIVATE_TEXT")):
            result = review.evaluate(*corpus())
        self.assertFalse(result["complete"])
        self.assertFalse(result["all_labels_match"])
        self.assertEqual(result["scan_errors"], 14)
        self.assertEqual(result["micro"]["tn"], 0)
        self.assertIsNone(result["micro"]["precision"])
        self.assertNotIn("PRIVATE_TEXT", json.dumps(result))

    def test_digest_and_invalid_schema_before_scanning(self):
        raw, digest = corpus()
        for invalid in ["0" * 64, digest.upper()]:
            with patch.object(review, "scan_file") as scan:
                with self.assertRaises(review.CorpusError):
                    review.evaluate(raw, invalid)
                scan.assert_not_called()
        bad = b'{"schema_version":1,"schema_version":1,"cases":[]}'
        with self.assertRaises(review.CorpusError):
            review.validate_corpus(bad, hashlib.sha256(bad).hexdigest())

    def test_schema_bounds_and_coverage(self):
        mutations = [
            lambda rows: rows[0].update(id="../case_001"),
            lambda rows: rows[0].update(suffix="/etc/passwd"),
            lambda rows: rows[0].update(source="a" * 8193),
            lambda rows: rows[1].update(source=rows[0]["source"]),
            lambda rows: rows[0].update(expected=["unknown"]),
            lambda rows: rows[0].update(expected=["AI-NHI-001"] * 2),
            lambda rows: rows[0].update(expected=[]),
            lambda rows: rows[1].update(id=rows[0]["id"]),
            lambda rows: rows[0].update(source="\ud800"),
            lambda rows: rows.pop(),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                rows = sample_cases()
                mutate(rows)
                with self.assertRaises(review.CorpusError):
                    review.validate_corpus(*corpus(rows))

    def test_cli_private_file_and_error_output(self):
        raw, digest = corpus()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "private.json"
            path.write_bytes(raw)
            path.chmod(0o600)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(review.main(["--corpus", str(path), "--sha256", digest]), 0)
            self.assertTrue(json.loads(out.getvalue())["complete"])
            path.chmod(0o644)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(review.main(["--corpus", str(path), "--sha256", digest]), 2)
            self.assertNotIn(str(path), out.getvalue())
            self.assertFalse(json.loads(out.getvalue())["complete"])


if __name__ == "__main__":
    unittest.main()
