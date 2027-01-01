import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from integrations.wazuh import archive_recovery as recovery


class RetentionMonitor(unittest.TestCase):
    def invoke(self,remaining,minimum=60):
        argv=["monitor-retention","--tenant","alpha","--exporter","worker",
              "--endpoint","https://localhost:9000","--ca","ca","--credential-file","private",
              "--receipt","receipt","--receipt-sha256","a"*64,"--min-remaining-seconds",str(minimum)]
        output=io.StringIO()
        with patch.object(recovery,"Archive"),patch.object(recovery,"recover") as read,redirect_stdout(output):
            if remaining is None:
                read.side_effect=ValueError("private data")
            else:
                read.return_value={"status":"WORM_PROJECTION_VERIFIED","retention_remaining_seconds":remaining}
            code=recovery.main(argv)
            if minimum>0:
                read.assert_called_once_with(read.call_args.args[0],"worker","receipt","a"*64)
            else:
                read.assert_not_called()
        return code,json.loads(output.getvalue())

    def test_below_and_at_threshold(self):
        for seconds,code,status in [(59,3,"WORM_RETENTION_LOW"),(60,0,"WORM_RETENTION_OK")]:
            self.assertEqual(self.invoke(seconds),(code,{"status":status,"remaining_seconds":seconds,"minimum_seconds":60}))

    def test_invalid_or_unverified_fails_closed(self):
        for args in [(None,60),(True,60),(10,0)]:
            self.assertEqual(self.invoke(*args),(2,{"status":"WORM_RETENTION_UNVERIFIED"}))
