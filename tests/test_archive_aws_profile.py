"""Offline synthetic AWS-specific archive configuration and request contracts."""
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
import tempfile
from time import time
import unittest
from unittest.mock import Mock, patch, sentinel
from types import SimpleNamespace

from integrations.wazuh.archive_delivery import (Archive, ArchiveDelivery, bucket_name, digest, main, utc,
                                                  resolve_role_session)
from integrations.wazuh.archive_recovery import main as recovery_main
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

    def test_aws_delivery_requires_single_explicit_retention_before_auth(self):
        for args in (self.cli_args(), self.sdk_cli_args()):
            for bad in (args[:-2], args+["--days","30"]):
                with self.subTest(source=args[8],count=len(bad)), redirect_stderr(StringIO()), \
                     patch("integrations.wazuh.archive_delivery.Archive") as archive, \
                     patch("integrations.wazuh.archive_delivery.ArchiveDelivery") as ledger, \
                     self.assertRaises(SystemExit) as stopped:
                    main(bad+["--state",str(self.root)])
                self.assertEqual(stopped.exception.code,2)
                archive.assert_not_called()
                ledger.assert_not_called()

    def test_aws_constructor_rejects_implicit_retention(self):
        with self.assertRaises(IntakeError):
            Archive(ENDPOINT,"alpha",self.ca,self.cred,aws_region=REGION,aws_account=ACCOUNT)
        self.factory.assert_not_called()

    def test_retention_window_denies_overlong_pending_write(self):
        client=self.profile()
        with patch.object(client,"check_bucket"),patch("integrations.wazuh.archive_delivery.time",return_value=1000):
            for until in (1000, 1001.5, 87401):
                with self.subTest(until=until),self.assertRaises(IntakeError):
                    client.put("key",b"test",until)
        client.client.put_object.assert_not_called()

    def test_explicit_delivery_passes_selected_days(self):
        with patch("integrations.wazuh.archive_delivery.ArchiveDelivery") as ledger, redirect_stdout(StringIO()):
            ledger.return_value.deliver.return_value={}
            self.assertEqual(main(self.cli_args()+["--state",str(self.root)]),0)
            self.assertEqual(ledger.return_value.deliver.call_args.args[0].days,1)

    def test_metadata_without_days_does_not_deliver(self):
        with patch("integrations.wazuh.archive_delivery.target_preflight",return_value={}), \
             patch("integrations.wazuh.archive_delivery.ArchiveDelivery") as ledger,redirect_stdout(StringIO()):
            self.assertEqual(main(self.cli_args()[:-2]+["--check-target"]),0)
            ledger.assert_not_called()
        self.factory.return_value.put_object.assert_not_called()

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


    def sdk_session(self, arn=None, account=ACCOUNT, token="synthetic_temporary_token"):
        session=Mock()
        source=session.get_credentials.return_value
        source.get_frozen_credentials.return_value=SimpleNamespace(
            access_key="synthetic_access",secret_key="synthetic_secret",token=token)
        sts=session.create_client.return_value
        sts.get_caller_identity.return_value={"Account":account,"Arn":arn if arn is not None else
            "arn:aws:sts::"+ACCOUNT+":assumed-role/ArchiveReader/lab-session"}
        return session,source,sts

    def test_resolve_one_frozen_session_exact_role_account_and_regional_tls(self):
        session,source,sts=self.sdk_session()
        auth=resolve_role_session(session,self.ca,REGION,ACCOUNT,"ArchiveReader",sentinel.config)
        self.assertEqual(auth,{"access_key":"synthetic_access","secret_key":"synthetic_secret",
                               "session_token":"synthetic_temporary_token"})
        session.get_credentials.assert_called_once_with()
        source.get_frozen_credentials.assert_called_once_with()
        session.create_client.assert_called_once_with(
            "sts",region_name=REGION,endpoint_url="https://sts."+REGION+".amazonaws.com",
            verify=str(self.ca),aws_access_key_id=auth["access_key"],
            aws_secret_access_key=auth["secret_key"],aws_session_token=auth["session_token"],
            config=sentinel.config)
        sts.get_caller_identity.assert_called_once_with()
        sts.close.assert_called_once_with()

    def test_role_session_static_or_missing_credentials_refused_before_sts(self):
        for token in (None,"","bad token"):
            session,source,sts=self.sdk_session(token=token)
            with self.subTest(token=token),self.assertRaises(IntakeError):
                resolve_role_session(session,self.ca,REGION,ACCOUNT,"ArchiveReader",sentinel.config)
            session.create_client.assert_not_called()
        session,source,sts=self.sdk_session()
        session.get_credentials.return_value=None
        with self.assertRaises(IntakeError):
            resolve_role_session(session,self.ca,REGION,ACCOUNT,"ArchiveReader",sentinel.config)
        session.create_client.assert_not_called()

    def test_role_identity_rejects_root_user_other_role_and_account_mismatch(self):
        for arn,account in (
            ("arn:aws:iam::"+ACCOUNT+":root",ACCOUNT),
            ("arn:aws:iam::"+ACCOUNT+":user/ArchiveReader",ACCOUNT),
            ("arn:aws:sts::"+ACCOUNT+":assumed-role/OtherRole/lab-session",ACCOUNT),
            ("arn:aws:sts::123456789013:assumed-role/ArchiveReader/lab-session",ACCOUNT),
            ("arn:aws:sts::"+ACCOUNT+":assumed-role/ArchiveReader/lab-session","123456789013"),
            ("arn:aws:sts::"+ACCOUNT+":assumed-role/ArchiveReader/extra/lab-session",ACCOUNT),
            ("arn:aws-cn:sts::"+ACCOUNT+":assumed-role/ArchiveReader/lab-session",ACCOUNT)):
            with self.subTest(arn=arn,account=account):
                session,source,sts=self.sdk_session(arn,account)
                with self.assertRaises(IntakeError):
                    resolve_role_session(session,self.ca,REGION,ACCOUNT,"ArchiveReader",sentinel.config)
                sts.close.assert_called_once_with()

    def test_native_sdk_role_has_same_target_and_never_reads_credential_file(self):
        baseline=self.profile()
        self.factory.reset_mock()
        auth={"access_key":"synthetic_access","secret_key":"synthetic_secret","session_token":"new_synthetic_token"}
        with patch("integrations.wazuh.archive_delivery.sdk_role_credentials",return_value=auth) as resolve, \
             patch("integrations.wazuh.archive_delivery.read_copy") as read:
            c=Archive(ENDPOINT,"alpha",self.ca,None,1,aws_region=REGION,
                      aws_account=ACCOUNT,aws_session_role="ArchiveReader")
        read.assert_not_called()
        resolve.assert_called_once_with(self.ca,REGION,ACCOUNT,"ArchiveReader")
        self.factory.assert_called_once_with(ENDPOINT,self.ca,auth,REGION)
        self.assertIs(c.sdk_role_verified,True)
        self.assertIs(baseline.sdk_role_verified,False)
        self.assertEqual(c.target,baseline.target)

    def test_sdk_role_source_exclusive_and_native_only(self):
        for args in (
            {"endpoint":ENDPOINT,"credential_file":self.cred,"aws_region":REGION,
             "aws_account":ACCOUNT,"aws_session_role":"ArchiveReader"},
            {"endpoint":ENDPOINT,"credential_file":None,"aws_region":REGION,
             "aws_account":ACCOUNT,"aws_session_role":None},
            {"endpoint":"https://archive.example.invalid:443","credential_file":None,
             "aws_session_role":"ArchiveReader"},
            {"endpoint":ENDPOINT,"credential_file":None,"aws_region":REGION,
             "aws_account":ACCOUNT,"aws_session_role":"bad/role"}):
            with self.subTest(args=args),patch("integrations.wazuh.archive_delivery.sdk_role_credentials") as resolve:
                with self.assertRaises(IntakeError):
                    Archive(tenant="alpha",ca=self.ca,days=1,**args)
                resolve.assert_not_called()
        self.factory.assert_not_called()

    def sdk_cli_args(self):
        args=self.cli_args()
        pos=args.index("--credential-file")
        args[pos:pos+2]=["--aws-session-role","ArchiveReader"]
        return args

    def test_sdk_role_cli_check_target_passes_redacted_identity_flag(self):
        client=self.factory.return_value
        client.get_bucket_location.return_value={"LocationConstraint":REGION}
        client.get_bucket_versioning.return_value={"Status":"Enabled"}
        client.get_object_lock_configuration.return_value={"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}}
        with patch("integrations.wazuh.archive_delivery.sdk_role_credentials",return_value=self.auth), \
             patch("integrations.wazuh.archive_delivery.Store") as store, redirect_stdout(StringIO()) as out:
            self.assertEqual(main(self.sdk_cli_args()+["--check-target"]),0)
        store.assert_not_called()
        report=json.loads(out.getvalue())
        self.assertIs(report["expected_aws_role_verified"],True)
        self.assertIs(report["write_authorization_verified"],False)
        self.assertIs(report["budget_verified"],False)
        self.assertNotIn(ACCOUNT,out.getvalue())
        self.assertNotIn("ArchiveReader",out.getvalue())
        self.assertNotIn(self.auth["session_token"],out.getvalue())
        client.put_object.assert_not_called()

    def test_sdk_role_failure_redacted_before_s3_or_store(self):
        with patch("integrations.wazuh.archive_delivery.sdk_role_credentials",side_effect=IntakeError("private role error")), \
             patch("integrations.wazuh.archive_delivery.Store") as store, redirect_stdout(StringIO()) as out, \
             redirect_stderr(StringIO()) as err:
            self.assertEqual(main(self.sdk_cli_args()+["--state",str(self.root)]),2)
        store.assert_not_called()
        self.factory.assert_not_called()
        self.assertEqual(out.getvalue(),"")
        self.assertNotIn("private role error",err.getvalue())

    def test_sdk_role_recovery_cli_uses_role_without_credential_file(self):
        args=["check-receipt"]+self.sdk_cli_args()+["--receipt","private-receipt.json","--receipt-sha256","a"*64]
        with patch("integrations.wazuh.archive_recovery.Archive") as archive, \
             patch("integrations.wazuh.archive_recovery.recover",return_value={"status":"synthetic"}) as recover, \
             redirect_stdout(StringIO()):
            self.assertEqual(recovery_main(args),0)
        archive.assert_called_once_with(ENDPOINT,"alpha",str(self.ca),None,1,
                                        aws_region=REGION,aws_account=ACCOUNT,aws_session_role="ArchiveReader")
        recover.assert_called_once()


    def test_sts_error_never_yields_credentials(self):
        session,source,sts=self.sdk_session()
        sts.get_caller_identity.side_effect=IntakeError("synthetic STS failure")
        with self.assertRaises(IntakeError):
            resolve_role_session(session,self.ca,REGION,ACCOUNT,"ArchiveReader",sentinel.config)
        sts.close.assert_called_once_with()

    def test_cli_rejects_both_or_neither_auth_source(self):
        args=self.cli_args()
        pos=args.index("--credential-file")
        no_auth=args[:pos]+args[pos+2:]
        both=args+["--aws-session-role","ArchiveReader"]
        for base in (no_auth,both):
            for command,argv in (
                (main,base+["--check-target"]),
                (recovery_main,["check-receipt"]+base+["--receipt","private.json","--receipt-sha256","a"*64])):
                with self.subTest(argv=argv),redirect_stderr(StringIO()),self.assertRaises(SystemExit):
                    command(argv)
        self.factory.assert_not_called()


if __name__=="__main__":
    unittest.main()
