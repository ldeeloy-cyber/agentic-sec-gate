import json
import tempfile
import unittest
from pathlib import Path

from scanner import build_active_rules, build_sarif, scan_file
from gate_core import GateError


class DetectionTests(unittest.TestCase):
    def scan(self, code, suffix=".py"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ("fixture" + suffix)
            path.write_text(code)
            return scan_file(path, Path(tmp), build_active_rules({}))

    def rules(self, code, suffix=".py"):
        return {f["rule_id"] for f in self.scan(code, suffix)}

    def test_branch_join(self):
        self.assertIn("AI-PRM-003", self.rules(
            "def run(user_input, flag):\n    data = 'safe'\n    if flag:\n        data = user_input\n    system_prompt = data\n"))

    def test_direct_return_summary(self):
        self.assertIn("AI-PRM-003", self.rules(
            "def forward(x):\n    return x\nsystem_prompt = forward(input())\n"))

    def test_keyword_and_role_sinks(self):
        self.assertIn("AI-PRM-003", self.rules("agent(instructions=input())\n"))
        self.assertIn("AI-PRM-003", self.rules("messages = [{'role':'system','content':input()}]\n"))

    def test_clean_interpolation_and_get(self):
        self.assertNotIn("AI-PRM-003", self.rules(
            "constant = {'x': 'trusted'}\nsystem_prompt = f'{constant.get(\"x\")}'\n"))

    def test_safe_reassignment(self):
        self.assertNotIn("AI-PRM-003", self.rules(
            "user_input = 'trusted literal'\nsystem_prompt = user_input\n"))

    def test_pinned_mcp(self):
        code = json.dumps({"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@1.2.3"]}}})
        self.assertNotIn("AI-MCP-005", self.rules(code, ".json"))

    def test_unpinned_mcp_and_http(self):
        code = "mcpServers:\n  fs:\n    command: npx\n    args: ['-y', '@modelcontextprotocol/server-filesystem']\n    url: http://example.invalid/mcp\n"
        self.assertTrue({"AI-MCP-004","AI-MCP-005"} <= self.rules(code, ".yaml"))

    def test_uvx_pins(self):
        from detection import unpinned_runner
        self.assertFalse(unpinned_runner("uvx", ["--from", "mcp-tool==1.2.3", "mcp-tool"]))
        self.assertTrue(unpinned_runner("uvx", ["mcp-tool"]))

    def test_invalid_manifest(self):
        with self.assertRaises(GateError):
            self.scan("{invalid", ".json")

    def test_fingerprint_deterministic(self):
        findings = self.scan("allow_shell = True\n")
        a = build_sarif(findings, build_active_rules({}))
        b = build_sarif(findings, build_active_rules({}))
        self.assertEqual(a["runs"][0]["results"][0]["partialFingerprints"],
                         b["runs"][0]["results"][0]["partialFingerprints"])

    def test_compact_sarif_producer_to_dashboard(self):
        import subprocess
        import sys
        root=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp)
            fixture=work/"fixture.py"
            fixture.write_text("allow_shell = True\n"*2291,encoding="utf-8")
            sarif=work/"results.sarif"
            scan=subprocess.run([sys.executable,str(root/"scanner.py"),"--path",
                                 str(fixture),"--mode","audit","--sarif",str(sarif)],
                                cwd=work,capture_output=True,text=True)
            self.assertEqual(scan.returncode,0,scan.stderr)
            raw=json.loads(sarif.read_text(encoding="utf-8"))
            results=raw["runs"][0]["results"]
            self.assertEqual(len(results),2291)
            self.assertTrue(all(set(x["partialFingerprints"])==
                                {"agenticSecGate/v1","agenticSecGate/v2"} for x in results))
            self.assertLess(sarif.stat().st_size,2_000_000)
            report=work/"governance.json"
            report.write_text(json.dumps({"schema_version":1,"status":"PASSED",
                "counts":{"HIGH":0,"MEDIUM":0},"risk_score":0,
                "agent_count":0,"identity_count":0,"tool_count":0}),encoding="utf-8")
            html=work/"dashboard.html"
            dash=subprocess.run([sys.executable,str(root/"dashboard.py"),
                                 "--sarif",str(sarif),"--governance",str(report),"--output",str(html)],
                                cwd=work,capture_output=True,text=True)
            self.assertEqual(dash.returncode,0,dash.stderr)
            self.assertIn("2291",html.read_text(encoding="utf-8"))

    def test_v2_fingerprint_stable_with_unrelated_line_insertion(self):
        a = self.scan("allow_shell = True\n")
        b = self.scan("# comment\n\nvalue = 1\nallow_shell   =   True\n")
        def keys(findings):
            return build_sarif(findings, build_active_rules({}))["runs"][0]["results"][0]["partialFingerprints"]
        self.assertEqual(keys(a)["agenticSecGate/v2"],keys(b)["agenticSecGate/v2"])
        self.assertNotEqual(keys(a)["agenticSecGate/v1"],keys(b)["agenticSecGate/v1"])
        self.assertEqual(a[0]["line"],1)
        self.assertEqual(b[0]["line"],4)

    def test_v2_distinguishes_repeated_findings_and_preserves_redaction(self):
        from scanner import _line_shape
        one = "openai_api_key = 'synthetic_fixture_key_one'"
        two = "openai_api_key = 'synthetic_fixture_key_two'"
        self.assertEqual(_line_shape(one),_line_shape(two))
        a = self.scan(one+"\n"+two+"\n")
        b = self.scan("# unrelated line\n"+one+"\n\n"+two+"\n")
        self.assertEqual(len(a),2)
        self.assertNotEqual(a[0]["stable_fingerprint"],a[1]["stable_fingerprint"])
        self.assertEqual([x["stable_fingerprint"] for x in a],
                         [x["stable_fingerprint"] for x in b])
        self.assertNotIn("synthetic_fixture",json.dumps(a))

    def test_v2_semantic_manifest_without_line_dependency(self):
        doc = '{"mcpServers":{"demo":{"command":"npx","args":["-y","mcp-demo"]}}}'
        a = self.scan(doc,".json")
        b = self.scan("\n\n"+doc,".json")
        self.assertEqual([f["stable_fingerprint"] for f in a],
                         [f["stable_fingerprint"] for f in b])

    def test_python_mcp_pinning(self):
        safe = 'command = ["npx", "-y", "mcp-demo@1.2.3"]\n'
        unsafe = 'command = ["npx", "-y", "mcp-demo"]\n'
        self.assertNotIn("AI-MCP-005", self.rules(safe))
        self.assertIn("AI-MCP-005", self.rules(unsafe))

    def test_multiple_runner_packages(self):
        from detection import unpinned_runner
        self.assertTrue(unpinned_runner("npx", ["-p", "mcp-demo@1.2.3", "-p", "other", "demo"]))
        self.assertFalse(unpinned_runner("npx", ["-p", "mcp-demo@1.2.3", "-p", "other@2.0.0", "demo"]))

    def test_duplicate_manifests_rejected(self):
        for suffix, code in [(".json", '{"mcpServers":{}, "mcpServers":{}}'),
                             (".yaml", "mcpServers: {}\nmcpServers: {}\n")]:
            with self.subTest(suffix=suffix):
                with self.assertRaises(GateError):
                    self.scan(code, suffix)

    def test_structured_rag(self):
        unsafe = "vector_store:\n  qdrant:\n    url: http://example.invalid\n    auth_enabled: false\n"
        safe = "vector_store:\n  qdrant:\n    url: https://example.invalid\n    auth_enabled: true\n"
        self.assertIn("AI-RAG-006", self.rules(unsafe, ".yaml"))
        self.assertNotIn("AI-RAG-006", self.rules(safe, ".yaml"))

    def test_untrusted_execution(self):
        self.assertIn("AI-OUT-007", self.rules("def run(model_output):\n    eval(model_output)\n"))
        self.assertIn("AI-OUT-007", self.rules("import subprocess\nsubprocess.run(input(), shell=True)\n"))
        self.assertNotIn("AI-OUT-007", self.rules("def run(model_output):\n    print(model_output)\n"))

    def test_bounded_scope(self):
        self.assertNotIn("AI-PRM-003", self.rules(
            "def one(user_input):\n    value = user_input\n"
            "def two():\n    value = 'safe'\n    system_prompt = value\n"))

    def test_bom_redacts_endpoint_paths(self):
        from scanner import build_ai_bom
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "fixture.py"
            path.write_text('mcp_url = "https://mcp.example.invalid/private-token?key=synthetic"\n')
            bom = build_ai_bom([path], root, [])
            self.assertEqual(bom["ai_and_mcp_endpoints"], ["https://mcp.example.invalid"])
            self.assertNotIn("private-token", json.dumps(bom))

    def test_framework_aliases(self):
        cases = [
            "from google.adk.agents import Agent as A\nA(instruction=input())\n",
            "import crewai as c\nc.Agent(backstory=input())\n",
            "from langchain_core.messages import SystemMessage\nSystemMessage(input())\n",
            "from langgraph.prebuilt import create_react_agent as make\nmake(prompt=input())\n",
        ]
        for code in cases:
            self.assertIn("AI-PRM-003", self.rules(code))

    def test_flow_forms(self):
        for code in [
            "def run(user_input):\n    x: str = user_input\n    system_prompt = x\n",
            "def run(user_input):\n    system_prompt = 'base'\n    system_prompt += user_input\n",
            "def run(user_input):\n    for x in user_input:\n        pass\n    system_prompt = x\n",
            "def run(user_input):\n    x = 'base'\n    while flag:\n        x = user_input\n    system_prompt = x\n",
            "def run(user_input):\n    with wrapper(user_input) as x:\n        system_prompt = x\n",
            "def run(user_input):\n    try:\n        x = user_input\n    except ValueError:\n        x = 'safe'\n    finally:\n        system_prompt = x\n",
            "class Agent:\n    def run(self,user_input):\n        self.system_prompt = user_input\n",
            "def run(user_input):\n    a,b = (user_input,'safe')\n    system_prompt = a\n",
            "def f(x):\n    return x\nsystem_prompt = f(x=input())\n",
        ]:
            with self.subTest(code=code):
                self.assertIn("AI-PRM-003",self.rules(code))

    def test_manifest_nonfinite_number(self):
        with self.assertRaises(GateError):
            self.scan('{"value":NaN}', ".json")

    def test_invalid_yaml(self):
        with self.assertRaises(GateError):
            self.scan("mcpServers: [", ".yml")

    def test_structured_mcp_wildcard_bind(self):
        self.assertIn("AI-MCP-005",self.rules('{"mcpServers":{"demo":{"host":"0.0.0.0"}}}',".json"))

    def test_runner_edge_options(self):
        from detection import unpinned_runner
        self.assertTrue(unpinned_runner("npx",["--package"]))
        self.assertTrue(unpinned_runner("uvx",["--unknown","pkg"]))
        self.assertFalse(unpinned_runner("npx",["--package=pkg@1.0.0","pkg"]))
        self.assertTrue(unpinned_runner("npx",["--"]))
        self.assertFalse(unpinned_runner("npx",["--","pkg@1.0.0"]))
        self.assertFalse(unpinned_runner("python",["demo.py"]))
