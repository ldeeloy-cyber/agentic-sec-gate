"""Direct CLI integration tests ensure coverage includes subprocess-equivalent paths."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import scanner
import dashboard
import governance_cli
import trusted_scan
from gate_core import GateError, load_config, safe_path, git
from governance import read_json

ROOT = Path(__file__).resolve().parents[1]


class CLIIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def invoke(self, main, args):
        cwd = Path.cwd()
        out, err = io.StringIO(), io.StringIO()
        try:
            os.chdir(self.root)
            with patch.object(sys, "argv", ["tool", *map(str,args)]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = main()
        finally:
            os.chdir(cwd)
        return rc, out.getvalue(), err.getvalue()

    def write(self, path, text):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def test_scan_modes_and_artifacts(self):
        self.write("app.py", "allow_shell = True\n")
        self.write(".agentic-sec.yml", "fail_on: [HIGH]\n")
        for args, expected in [(["--mode","audit"],0),(["--mode","enforce"],1),
                               (["--fail-on","MEDIUM"],0),(["--fail-on-error"],1),
                               (["--mode","audit","--fail-on","HIGH"],2),(["--fail-on","BOGUS"],2)]:
            with self.subTest(args=args):
                rc, _, _ = self.invoke(scanner.main,args+["--sarif","output/results.sarif","--ai-bom","output/inventory.json","--path","app.py"])
                self.assertEqual(rc,expected)
        self.assertEqual(json.loads((self.root/"output/inventory.json").read_text())["findings_summary"]["total"],1)

    def test_scan_default_config_and_ignore(self):
        self.write("app.py","x = 1\n")
        self.write("examples/sample.py","allow_shell = True\n")
        self.write(".agentic-sec.yml","ignore_paths: [examples]\n")
        self.write("notes.md","ignored")
        self.write(".git/ignored.py","allow_shell = True")
        self.assertEqual(self.invoke(scanner.main,[])[0],0)
        self.assertEqual(self.invoke(scanner.main,["--include-ignored"])[0],1)
        self.assertEqual(self.invoke(scanner.main,["--path","missing.py"])[0],2)
        self.assertEqual(self.invoke(scanner.main,["--diff-only","--path","app.py"])[0],2)

    def test_rule_overrides(self):
        self.write("app.py","allow_shell = True\n")
        self.write(".agentic-sec.yml","rules:\n  AI-AGT-002:\n    enabled: false\n")
        self.assertEqual(self.invoke(scanner.main,[])[0],0)
        self.write(".agentic-sec.yml","rules:\n  AI-AGT-002:\n    severity: LOW\n")
        self.assertEqual(self.invoke(scanner.main,[])[0],0)
        self.assertEqual(self.invoke(scanner.main,["--fail-on","LOW"])[0],1)

    def test_invalid_policy_variants(self):
        for cfg in ["[]","unknown: true","fail_on: [BAD]","ignore_paths: bad",
                    "ignore_paths: [../outside]","rules: []","rules:\n  unknown: {}",
                    "rules:\n  AI-AGT-002:\n    severity: BAD","fail_on: ["]:
            with self.subTest(cfg=cfg):
                p=self.write("policy.yml",cfg)
                with self.assertRaises(GateError):
                    load_config(p,{"AI-AGT-002"})

    def test_invalid_files(self):
        p=self.root/"binary.py"
        p.write_bytes(b"\xff")
        self.assertEqual(self.invoke(scanner.main,["--path",p])[0],2)
        p.write_bytes(b"x"*(5*1024*1024+1))
        self.assertEqual(self.invoke(scanner.main,["--path",p])[0],2)
        p=self.write("bad\nname.py","x = 1")
        with self.assertRaises(GateError):
            safe_path(p,self.root)

    def test_invalid_config_size(self):
        p=self.root/"policy.yml"
        p.write_bytes(b" " * 2_000_001)
        with self.assertRaises(GateError):
            load_config(p,set())

    def test_outside_path_denied(self):
        with self.assertRaises(GateError):
            safe_path(ROOT/"scanner.py",self.root)

    def test_git_failure(self):
        with self.assertRaises(GateError):
            git(self.root,"rev-parse","HEAD")

    def test_diff_cli(self):
        def run(*args):
            return subprocess.check_output(["git",*args],cwd=self.root,stderr=subprocess.DEVNULL).decode().strip()
        run("init")
        run("config","user.name","Test")
        run("config","user.email","test@example.invalid")
        run("commit","--allow-empty","-m","base")
        base=run("rev-parse","HEAD")
        self.write("app.py","allow_shell = True\n")
        run("add","app.py")
        run("commit","-m","fixture")
        head=run("rev-parse","HEAD")
        self.assertEqual(self.invoke(scanner.main,["--diff-only","--base-ref",base,"--head-ref",head])[0],1)
        self.assertEqual(self.invoke(scanner.main,["--diff-only","--base-ref",base,"--head-ref",base])[0],2)
        self.assertEqual(self.invoke(scanner.main,["--diff-only","--base-ref",head,"--head-ref",head])[0],0)
        self.write("policy.yml","fail_on: [HIGH]\n")
        args=["--repo",self.root,"--base-ref",base,"--head-ref",head,"--policy",self.root/"policy.yml"]
        self.assertEqual(self.invoke(trusted_scan.main,args)[0],1)
        self.assertEqual(self.invoke(trusted_scan.main,args+["--policy","missing.yml"])[0],2)

    def test_governance_and_dashboard_cli(self):
        args=["--inventory",ROOT/"labs/inventory.json","--registry",ROOT/"labs/registry.json","--bom","bom.json"]
        rc,output,_=self.invoke(governance_cli.main,args)
        self.assertEqual(rc,0)
        self.write("governance.json",output)
        self.assertEqual(read_json(self.root/"bom.json")["bomFormat"],"CycloneDX")
        self.write("app.py","allow_shell = True\n")
        self.assertEqual(self.invoke(scanner.main,["--path","app.py","--mode","audit","--sarif","results.sarif"])[0],0)
        rc,_,_=self.invoke(dashboard.main,["--sarif","results.sarif","--governance","governance.json","--output","dashboard.html"])
        self.assertEqual(rc,0)
        self.assertIn("Security Command Center",(self.root/"dashboard.html").read_text())
        self.assertEqual(self.invoke(dashboard.main,["--sarif","missing","--governance","governance.json"])[0],2)
        self.assertEqual(self.invoke(governance_cli.main,["--inventory","missing","--registry",ROOT/"labs/registry.json"])[0],2)
