"""Small labeled smoke corpus. Not an external or representative benchmark."""
import json
import tempfile
from pathlib import Path
from scanner import build_active_rules, scan_file

CASES = [
    ("branch", ".py", "def run(user_input, flag):\n    value = 'ok'\n    if flag:\n        value = user_input\n    system_prompt = value\n", {"AI-PRM-003"}),
    ("role", ".py", "messages = [{'role': 'system', 'content': input()}]\n", {"AI-PRM-003"}),
    ("clean", ".py", "constant = 'trusted'\nsystem_prompt = f'{constant}'\n", set()),
    ("separated", ".py", "messages = [{'role': 'user', 'content': input()}]\n", set()),
    ("agency", ".py", "allow_shell = True\n", {"AI-AGT-002"}),
    ("safe_agency", ".py", "allow_shell = False\n", set()),
    ("mcp_pinned", ".json", '{"mcpServers":{"demo":{"command":"npx","args":["-y","mcp-demo@1.2.3"]}}}', set()),
    ("mcp_unpinned", ".json", '{"mcpServers":{"demo":{"command":"npx","args":["-y","mcp-demo"]}}}', {"AI-MCP-005"}),
    ("mcp_http", ".json", '{"mcpServers":{"demo":{"url":"http://demo.invalid/mcp"}}}', {"AI-MCP-004"}),
    ("mcp_https", ".json", '{"mcpServers":{"demo":{"url":"https://demo.invalid/mcp"}}}', set()),
    ("output_execution", ".py", "def run(model_output):\n    eval(model_output)\n", {"AI-OUT-007"}),
    ("output_display", ".py", "def run(model_output):\n    print(model_output)\n", set()),
    ("rag_http", ".yaml", "qdrant:\n  url: http://demo.invalid\n", {"AI-RAG-006"}),
    ("rag_tls", ".yaml", "qdrant:\n  url: https://demo.invalid\n", set()),
    ("mcp_python_pinned", ".py", 'command = ["npx", "-y", "mcp-demo@1.2.3"]\n', set()),
    ("mcp_python_unpinned", ".py", 'command = ["npx", "-y", "mcp-demo"]\n', {"AI-MCP-005"}),
]


def main():
    tp = fp = fn = 0
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, suffix, content, expected in CASES:
            path = root / (name + suffix)
            path.write_text(content)
            actual = {f["rule_id"] for f in scan_file(path, root, build_active_rules({}))}
            tp += len(expected & actual)
            fp += len(actual - expected)
            fn += len(expected - actual)
            rows.append({"case":name, "expected":sorted(expected), "actual":sorted(actual)})
    print(json.dumps({"scope":"16 hand-authored smoke cases; not generalizable", "tp":tp,"fp":fp,"fn":fn,
                      "precision":tp/(tp+fp) if tp+fp else None,
                      "recall":tp/(tp+fn) if tp+fn else None, "cases":rows}, indent=2))
    return int(bool(fp or fn))


if __name__ == "__main__":
    raise SystemExit(main())
