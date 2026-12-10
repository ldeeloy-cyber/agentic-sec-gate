import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from dashboard import summarize, render, ReportStore, handler
from gate_core import GateError


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.sarif = {"version": "2.1.0", "runs": [{"results": [
            {"properties": {"severity": "HIGH"}, "message": {"text": "private-source-marker"}}]}]}
        self.gov = {"schema_version": 1, "status": "PASSED", "risk_score": 0, "counts": {"HIGH": 0, "MEDIUM": 0},
                    "agent_count": 1, "identity_count": 1, "tool_count": 2}

    def test_real_counts_only(self):
        result = summarize(self.sarif, self.gov)
        self.assertEqual(result["scan_findings"]["HIGH"], 1)
        self.assertEqual(result["scan_total"], 1)
        self.assertNotIn("private-source-marker", render(result))

    def test_invalid_severity(self):
        self.sarif["runs"][0]["results"][0]["properties"]["severity"] = "UNKNOWN"
        with self.assertRaises(GateError):
            summarize(self.sarif, self.gov)

    def test_inconsistent_score(self):
        self.gov["risk_score"] = 99
        with self.assertRaises(GateError):
            summarize(self.sarif, self.gov)

    def test_tenant_and_role(self):
        store = ReportStore()
        report = summarize(self.sarif, self.gov)
        store.provision("alpha", "a"*40, "viewer", report)
        store.provision("beta", "b"*40, "admin", report)
        self.assertIsNone(store.access("a"*40, "beta"))
        self.assertIsNone(store.access("a"*40, "alpha", "admin"))
        self.assertIsNotNone(store.access("b"*40, "beta", "admin"))
        self.assertIsNone(store.access("x"*40, "alpha"))

    def test_api_over_loopback(self):
        store = ReportStore()
        store.provision("alpha", "a"*40, "viewer", summarize(self.sarif, self.gov))
        with ThreadingHTTPServer(("127.0.0.1", 0), handler(store)) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/api/v1/alpha/summary"
                with urlopen(Request(url, headers={"Authorization": "Bearer " + "a"*40}), timeout=3) as response:
                    self.assertEqual(response.status, 200)
                    self.assertNotIn(b"private-source-marker", response.read())
                with self.assertRaises(HTTPError) as denied:
                    urlopen(Request(url, headers={"Authorization": "Bearer " + "b"*40}), timeout=3)
                self.assertEqual(denied.exception.code, 403)
            finally:
                server.shutdown()
                thread.join(timeout=3)
