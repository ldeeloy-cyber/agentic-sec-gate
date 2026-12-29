"""Offline synthetic AWS-specific archive configuration and request contracts."""
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
import tempfile
from time import time
import unittest
from unittest.mock import Mock, patch

from integrations.wazuh.archive_delivery import Archive, ArchiveDelivery, bucket_name, digest, main, utc
from integrations.wazuh.remote_ingest import IntakeError, canonical

ACCOUNT="123456789012"  # Synthetic account identifier; no live AWS operations.
REGION="sa-east-1"
ENDPOINT="https://s3.sa-east-1.amazonaws.com:443"


class AWSArchiveProfileTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.ca=self.root/"ca.pem"
        self.ca.write_bytes(b"synthetic CA")
        self.cred=self.root/"session.json"
        self.auth={"access_key":"synthetic_access","secret_key":"synthetic_secret",
                   "session_token":"synthetic_session_token"}
        self.write_auth(self.auth)
        self.factory=patch("integrations.wazuh.archive_delivery.s3_client").start()
        self.addCleanup(patch.stopall)

    def write_auth(self,value):
        self.cred.write_text(json.dumps(value))
        self.cred.chmod(0o600)

    def profile(self,endpoint=ENDPOINT,region=REGION,account=ACCOUNT):
        return Archive(endpoint,"alpha",self.ca,self.cred,1,aws_region=region,aws_account=account)

    def test_native_session_target_binding_and_rotation(self):
        a=self.profile()
        self.assertEqual(a.bucket,bucket_name("alpha",ACCOUNT))
        self.assertEqual(len(a.bucket),61)
        self.factory.assert_called_with(ENDPOINT,self.ca,self.auth,REGION)
        self.assertEqual(ArchiveDelivery.scope(a,"worker"),(a.target,"alpha","worker"))
        self.write_auth(self.auth|{"session_token":"replacement_synthetic_token"})
        self.assertEqual(self.profile().target,a.target)
        b=self.profile(account="123456789013")
        self.assertNotEqual(a.bucket,b.bucket)
        self.assertNotEqual(a.target,b.target)
        c=self.profile(endpoint="https://s3.us-east-1.amazonaws.com:443",region="us-east-1")
        self.assertNotEqual(a.target,c.target)

    def test_native_profile_rejects_partial_untrusted_or_static_configuration(self):
        for endpoint,region,account in (
            (ENDPOINT,None,None),(ENDPOINT,REGION,None),(ENDPOINT,None,ACCOUNT),
            ("https://s3.sa-east-1.amazonaws.com.evil.invalid:443",REGION,ACCOUNT),
            ("https://s3.us-east-1.amazonaws.com:443",REGION,ACCOUNT),
            ("https://s3.sa-east-1.amazonaws.com:444",REGION,ACCOUNT),
            ("https://s3.sa-east-1.amazonaws.com:443/path",REGION,ACCOUNT),
            (ENDPOINT,REGION,"123"),(ENDPOINT,"us-gov-west-1",ACCOUNT)):
            with self.subTest(endpoint=endpoint,region=region,account=account):
                self.factory.reset_mock()
                with self.assertRaises(IntakeError):
                    self.profile(endpoint,region,account)
                self.factory.assert_not_called()
        self.write_auth({"access_key":"synthetic_access","secret_key":"synthetic_secret"})
        with self.assertRaises(IntakeError):
            self.profile()
        self.write_auth(self.auth|{"session_token":"bad token"})
        with self.assertRaises(IntakeError):
            self.profile()

    def test_compatible_identity_unchanged_and_no_aws_session_forwarding(self):
        endpoint="https://archive.example.invalid:443"
        self.write_auth({"access_key":"synthetic_access","secret_key":"synthetic_secret"})
        c=self.profile(endpoint,None,None)
        historical=digest(canonical({"origin":endpoint,"bucket":bucket_name("alpha"),
                       "ca_sha256":digest(self.ca.read_bytes()),"days":1}))
        self.assertEqual(c.target,historical)
        self.assertEqual(c.bucket_args(),{"Bucket":c.bucket})
        self.write_auth(self.auth)
        with self.assertRaises(IntakeError):
            self.profile(endpoint,None,None)

    def test_region_owner_and_exact_version_read(self):
        c=self.profile()
        c.client=Mock()
        args={"Bucket":c.bucket,"ExpectedBucketOwner":ACCOUNT}
        c.client.get_bucket_location.return_value={"LocationConstraint":REGION}
        c.client.get_bucket_versioning.return_value={"Status":"Enabled"}
        c.client.get_object_lock_configuration.return_value={"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}}
        raw=b'{"synthetic":true}';until=int(time())+3600
        c.client.get_object.return_value={"VersionId":"v1","ContentLength":len(raw),"Body":BytesIO(raw),
                                         "Metadata":{"sha256":digest(raw)}}
        c.client.get_object_retention.return_value={"Retention":{"Mode":"COMPLIANCE","RetainUntilDate":utc(until)}}
        self.assertEqual(c.verify("key",raw,until,"v1")["version_id"],"v1")
        c.client.get_bucket_location.assert_called_once_with(**args)
        c.client.get_bucket_versioning.assert_called_once_with(**args)
        c.client.get_object_lock_configuration.assert_called_once_with(**args)
        c.client.get_object.assert_called_once_with(**args,Key="key",VersionId="v1")
        c.client.get_object_retention.assert_called_once_with(**args,Key="key",VersionId="v1")

    def test_wrong_region_or_owner_fails_before_version_read(self):
        c=self.profile()
        c.client=Mock()
        c.client.get_bucket_location.return_value={"LocationConstraint":"eu-west-1"}
        with self.assertRaises(IntakeError):
            c.fetch_version("key","a"*64,int(time())+3600,"v1")
        c.client.get_bucket_versioning.assert_not_called()
        c.client.get_object.assert_not_called()
        c.client.get_bucket_location.side_effect=IntakeError("owner mismatch")
        with self.assertRaises(IntakeError):
            c.fetch_version("key","a"*64,int(time())+3600,"v1")
        c.client.get_object.assert_not_called()

    def test_legacy_location_mapping(self):
        for region,location in (("us-east-1",None),("eu-west-1","EU")):
            with self.subTest(region=region):
                c=self.profile("https://s3."+region+".amazonaws.com:443",region)
                c.client=Mock()
                c.client.get_bucket_location.return_value={"LocationConstraint":location}
                c.client.get_bucket_versioning.return_value={"Status":"Enabled"}
                c.client.get_object_lock_configuration.return_value={"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}}
                c.check_bucket()

    def cli_args(self):
        return ["--endpoint",ENDPOINT,"--tenant","alpha","--exporter","worker","--ca",str(self.ca),
                "--credential-file",str(self.cred),"--aws-account",ACCOUNT,"--aws-region",REGION,
                "--days","1"]

    def test_target_preflight_cli_no_store_no_object_operations(self):
        client=self.factory.return_value
        args={"Bucket":bucket_name("alpha",ACCOUNT),"ExpectedBucketOwner":ACCOUNT}
        client.get_bucket_location.return_value={"LocationConstraint":REGION}
        client.get_bucket_versioning.return_value={"Status":"Enabled"}
        client.get_object_lock_configuration.return_value={"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}}
        with patch("integrations.wazuh.archive_delivery.Store") as store, redirect_stdout(StringIO()) as out:
            self.assertEqual(main(self.cli_args()+["--check-target"]),0)
        store.assert_not_called()
        client.get_bucket_location.assert_called_once_with(**args)
        client.get_bucket_versioning.assert_called_once_with(**args)
        client.get_object_lock_configuration.assert_called_once_with(**args)
        for name in ("put_object","get_object","get_object_retention","head_object","delete_object"):
            getattr(client,name).assert_not_called()
        report=json.loads(out.getvalue())
        self.assertEqual(report["status"],"ARCHIVE_TARGET_METADATA_VERIFIED")
        self.assertIs(report["expected_aws_owner_and_region_checked"],True)
        for key in ("write_authorization_verified","object_retention_verified","budget_verified",
                    "remote_pilot_accepted","production_acceptance"):
            self.assertIs(report[key],False)
        self.assertNotIn(self.auth["session_token"],out.getvalue())

    def test_target_preflight_rejects_ambiguous_write_intent_or_missing_state(self):
        for args in (["--check-target","--state",str(self.root)],
                     ["--check-target","--limit","1"],
                     ["--check-target","--verify-batch","a"*64],
                     ["--state",str(self.root),"--verify-batch","a"*64,"--limit","1"],[]):
            with self.subTest(args=args):
                self.factory.reset_mock()
                with redirect_stderr(StringIO()),self.assertRaises(SystemExit) as context:
                    main(self.cli_args()+args)
                self.assertEqual(context.exception.code,2)
                self.factory.assert_not_called()

    def test_empty_verify_batch_never_falls_through_to_delivery(self):
        with patch("integrations.wazuh.archive_delivery.ArchiveDelivery") as ledger, redirect_stderr(StringIO()):
            ledger.return_value.verify.side_effect=IntakeError("Invalid batch ID")
            self.assertEqual(main(self.cli_args()+["--state",str(self.root),"--verify-batch",""]),2)
        ledger.return_value.verify.assert_called_once()
        ledger.return_value.deliver.assert_not_called()

    def test_target_preflight_failure_has_no_success_or_storage_side_effect(self):
        client=self.factory.return_value
        client.get_bucket_location.side_effect=IntakeError("synthetic private remote error")
        with patch("integrations.wazuh.archive_delivery.Store") as store, redirect_stdout(StringIO()) as out, \
                redirect_stderr(StringIO()) as err:
            self.assertEqual(main(self.cli_args()+["--check-target"]),2)
        store.assert_not_called()
        self.assertEqual(out.getvalue(),"")
        self.assertNotIn("synthetic private remote error",err.getvalue())
        client.put_object.assert_not_called()


if __name__=="__main__":
    unittest.main()
