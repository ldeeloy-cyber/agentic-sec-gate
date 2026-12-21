"""Guard the versions used in real CI and isolated package builds against drift."""
import re
from pathlib import Path
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]


class BuildDependencyTests(unittest.TestCase):
    def test_build_requirements_match_package_and_ci(self):
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        pins = (ROOT / "requirements-build.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(pins), len(set(pins)))
        self.assertTrue(all(re.fullmatch(r"[a-zA-Z0-9_-]+==[0-9.]+", pin) for pin in pins))
        declared = re.search(r'^requires\s*=\s*\[(.*?)\]', project, re.M).group(1)
        self.assertEqual(set(re.findall(r'"([^"]+)"', declared)),
                         {pin for pin in pins if not pin.startswith("coverage==")})
        versions = dict(pin.split("==") for pin in pins)
        self.assertGreaterEqual(tuple(map(int, versions["setuptools"].split("."))), (84, 1, 0))
        self.assertGreaterEqual(tuple(map(int, versions["wheel"].split("."))), (0, 46, 2))
        workflow = yaml.safe_load((ROOT / ".github/workflows/agentic-sec-gate.yml").read_text())
        steps = workflow["jobs"]["package"]["steps"]
        install = [step["run"] for step in steps if "run" in step and "pip install" in step["run"]
                   and "requirements-build.txt" in step["run"]]
        self.assertEqual(len(install), 1)
        self.assertIn("-r requirements-build.txt -r requirements.txt", install[0])

    def test_runtime_pin_matches_package(self):
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        declared = re.search(r'^dependencies\s*=\s*\[(.*?)\]', project, re.M).group(1)
        pins = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual(set(re.findall(r'"([^"]+)"', declared)), set(pins))
        versions = dict(pin.split("==") for pin in pins)
        self.assertGreaterEqual(tuple(map(int, versions["PyYAML"].split("."))), (6, 0, 5))
