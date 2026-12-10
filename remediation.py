"""Deterministic, review-only remediation for a narrow class of Python settings.

Never executes the source, edits the input file, commits, or merges changes.
"""
import ast
import difflib
import tempfile
from pathlib import Path
from gate_core import GateError
from scanner import build_active_rules, scan_file

SETTINGS = {"allow_shell", "allow_code_execution", "allow_dangerous_code"}


def findings(source):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / "candidate.py"
        path.write_text(source, encoding="utf-8")
        return scan_file(path, root, build_active_rules({}))


def propose(source):
    if not isinstance(source, str) or len(source.encode()) > 500_000:
        raise GateError("Source exceeds remediation budget")
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise GateError("Invalid remediation source") from exc
    lines = source.splitlines(keepends=True)
    edits = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        value = node.value
        if (isinstance(target, ast.Name) and target.id in SETTINGS and
                isinstance(value, ast.Constant) and value.value is True and
                value.lineno == value.end_lineno):
            # AST column offsets are UTF-8 byte offsets, not character indexes.
            raw = lines[value.lineno-1].encode()
            if raw[value.col_offset:value.end_col_offset] == b"True":
                edits.add((value.lineno-1, value.col_offset, value.end_col_offset))
    for row, start, end in sorted(edits, reverse=True):
        raw = lines[row].encode()
        lines[row] = (raw[:start] + b"False" + raw[end:]).decode()
    after = "".join(lines)
    before_findings = findings(source)
    after_findings = findings(after)
    before_rules = {x["rule_id"] for x in before_findings}
    after_rules = {x["rule_id"] for x in after_findings}
    before_agency = sum(x["rule_id"] == "AI-AGT-002" for x in before_findings)
    after_agency = sum(x["rule_id"] == "AI-AGT-002" for x in after_findings)
    improved = before_agency > after_agency and not (after_rules - before_rules)
    patch = "".join(difflib.unified_diff(source.splitlines(keepends=True), after.splitlines(keepends=True),
                                        fromfile="original.py", tofile="proposed.py"))
    return {"status": "REVIEW_REQUIRED" if edits and improved else "NO_VALIDATED_PROPOSAL",
            "edits": len(edits), "before_findings": len(before_findings),
            "after_findings": len(after_findings), "scanner_improved": improved,
            "patch": patch if improved else "",
            "note": "Static regression only; human approval and application tests are mandatory."}
