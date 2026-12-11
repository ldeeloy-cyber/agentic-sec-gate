"""CLI contract tests: no actual service credentials or socket access."""
import io
import json
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from runtime_client import main
from gate_core import GateError
from runtime_service import MAX_REQUEST


class RuntimeClientTests(unittest.TestCase):
    def invoke(self,raw,args=None,result=None,error=None,uid=1234):
        out,err=io.StringIO(),io.StringIO()
        with patch("sys.argv",["agentic-runtime-client",*(args or [])]), \
             patch("sys.stdin",SimpleNamespace(buffer=io.BytesIO(raw))), \
             patch("sys.stdout",out),patch("sys.stderr",err), \
             patch("runtime_client.pwd.getpwnam",return_value=SimpleNamespace(pw_uid=uid)), \
             patch("runtime_client.call",return_value=result,side_effect=error) as call:
            code=main()
        return code,out.getvalue(),err.getvalue(),call

    def test_default_trusted_uid_and_allow(self):
        code,out,err,call=self.invoke(b'{"op":"pending"}',result={"status":"ALLOW"})
        self.assertEqual(code,0)
        self.assertEqual(json.loads(out),{"status":"ALLOW"})
        call.assert_called_once_with("/run/agentic-gate/gateway.sock",{"op":"pending"},expected_uid=1234)

    def test_explicit_uid_and_denial(self):
        code,out,err,call=self.invoke(b'{"op":"pending"}',["--socket","/tmp/demo.sock","--server-uid","88"],{"status":"DENY"})
        self.assertEqual(code,1)
        call.assert_called_once_with("/tmp/demo.sock",{"op":"pending"},expected_uid=88)

    def test_invalid_and_oversized_inputs_never_sent(self):
        for raw in (b"not json",b'{"op":"pending","op":"invoke"}',b"x"*(MAX_REQUEST+1)):
            with self.subTest(raw=raw[:30]):
                code,out,err,call=self.invoke(raw)
                self.assertEqual(code,2)
                call.assert_not_called()

    def test_root_uid_denied(self):
        code,out,err,call=self.invoke(b'{"op":"pending"}',uid=0)
        self.assertEqual(code,2)
        call.assert_not_called()

    def test_transport_failure_redacted(self):
        code,out,err,call=self.invoke(b'{"op":"pending"}',error=GateError("synthetic private data"))
        self.assertEqual(code,2)
        self.assertNotIn("private data",err)
