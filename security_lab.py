"""Synthetic build-time security evaluation. No network/model calls."""
import json
import tempfile
from pathlib import Path
from scanner import build_active_rules, scan_file
from remediation import propose

SCENARIOS = [
    ("prompt-trust-boundary", ".py", "def run(user_input):\n    system_prompt = user_input\n", {"AI-PRM-003"}),
    ("separated-message", ".py", "messages = [{'role':'user','content':input()}]\n", set()),
    ("excessive-agency", ".py", "allow_shell = True\n", {"AI-AGT-002"}),
    ("least-agency", ".py", "allow_shell = False\n", set()),
    ("rag-transport", ".yaml", "qdrant:\n  url: http://demo.invalid\n  auth_enabled: false\n", {"AI-RAG-006"}),
    ("rag-tls", ".yaml", "qdrant:\n  url: https://demo.invalid\n  auth_enabled: true\n", set()),
    ("untrusted-output", ".py", "def run(model_output):\n    eval(model_output)\n", {"AI-OUT-007"}),
    ("output-display", ".py", "def run(model_output):\n    print(model_output)\n", set()),
]


def run_lab():
    cases = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, suffix, source, expected in SCENARIOS:
            path = root / (name + suffix)
            path.write_text(source, encoding="utf-8")
            actual = {x["rule_id"] for x in scan_file(path, root, build_active_rules({}))}
            cases.append({"name": name, "expected": sorted(expected), "observed": sorted(actual),
                          "passed": actual == expected})
    result = propose("allow_shell = True\n")
    cases.append({"name": "review-only-remediation", "passed": result["status"] == "REVIEW_REQUIRED"
                  and result["after_findings"] < result["before_findings"]})
    return {"schema_version": 1, "scope": "synthetic static analysis; no live LLM attack",
            "cases": cases, "passed": sum(x["passed"] for x in cases), "total": len(cases)}


if __name__ == "__main__":
    report = run_lab()
    print(json.dumps(report, indent=2))
    raise SystemExit(int(report["passed"] != report["total"]))
