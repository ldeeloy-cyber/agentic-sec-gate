"""Version-pinned S3 COMPLIANCE archive of committed SIEM projections.

The WORM cursor is independent of the indexer and offline-copy cursors.
The object store and its administrative/physical trust boundary are external.
"""
import argparse
from contextlib import closing
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
from time import time
from urllib.parse import urlsplit

from integrations.wazuh.delivery import digest, manifest, read_copy
from integrations.wazuh.remote_ingest import (
    Store, IntakeError, MAX_BODY, MAX_STORED, HEX64, canonical, decode, label, require,
)

AWS_ACCOUNT = re.compile(r"[0-9]{12}")
AWS_REGION = re.compile(r"[a-z]{2}-[a-z]+-[1-9][0-9]?")
AWS_ROLE = re.compile(r"[A-Za-z0-9_+=,.@-]{1,64}")
AWS_ASSUMED_ROLE = re.compile(r"arn:aws:sts::([0-9]{12}):assumed-role/([A-Za-z0-9_+=,.@-]{1,64})/([A-Za-z0-9_+=,.@-]{2,64})")
_UNSET_DAYS = object()
MAX_BATCH = 100
MAX_OBJECT = MAX_BODY + 4096
FIELDS = ("batch_id", "first_seq", "last_seq", "event_count", "sha256")


def bucket_name(tenant, aws_account=None):
    suffix = digest(label(tenant).encode("ascii"))[:32]
    if aws_account is None:
        return "agentic-archive-" + suffix
    require(type(aws_account) is str and AWS_ACCOUNT.fullmatch(aws_account), "Invalid AWS account")
    return "agentic-archive-" + aws_account + "-" + suffix


def object_key(exporter, batch_id):
    require(type(batch_id) is str and HEX64.fullmatch(batch_id), "Invalid batch ID")
    return "exporters/" + digest(label(exporter).encode("ascii")) + "/" + batch_id + ".json"


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc)


def version_id(value):
    require(type(value) is str and 1 <= len(value) <= 1024 and value != "null"
            and all(33 <= ord(c) <= 126 for c in value), "Missing object version")
    return value


def validated_credentials(auth, native):
    required = {"access_key","secret_key","session_token"} if native else {"access_key","secret_key"}
    require(type(auth) is dict and set(auth) == required
            and all(type(v) is str and 3 <= len(v) <= (16384 if k == "session_token" else 256)
                    and all(33 <= ord(c) <= 126 for c in v) for k,v in auth.items()),
            "Invalid archive credential")
    return auth


def resolve_role_session(session, ca, region, account, expected_role, config):
    """Freeze one SDK credential set and verify that exact set via regional STS.

    The caller must configure a trusted SDK credential provider. No access
    credentials are written to disk or returned in a report by this adapter.
    """
    require(type(expected_role) is str and AWS_ROLE.fullmatch(expected_role)
            and type(account) is str and AWS_ACCOUNT.fullmatch(account)
            and type(region) is str and AWS_REGION.fullmatch(region),
            "Expected native AWS role, account and region required")
    credentials = session.get_credentials()
    require(credentials is not None, "Temporary AWS role session required")
    frozen = credentials.get_frozen_credentials()
    auth = validated_credentials({"access_key":frozen.access_key, "secret_key":frozen.secret_key,
                                  "session_token":frozen.token}, True)
    # Pass the same in-memory snapshot to both STS and S3, rather than allow
    # another provider resolution or refresh between verification and use.
    sts = session.create_client("sts", region_name=region,
                                endpoint_url="https://sts."+region+".amazonaws.com",
                                verify=str(ca), aws_access_key_id=auth["access_key"],
                                aws_secret_access_key=auth["secret_key"],
                                aws_session_token=auth["session_token"], config=config)
    with closing(sts):
        identity = sts.get_caller_identity()
    require(type(identity) is dict and identity.get("Account") == account
            and type(identity.get("Arn")) is str and len(identity["Arn"]) <= 2048,
            "Unexpected AWS session account or identity")
    match = AWS_ASSUMED_ROLE.fullmatch(identity["Arn"])
    require(match is not None and match.group(1) == account and match.group(2) == expected_role,
            "Unexpected AWS role identity")
    return auth


def sdk_role_credentials(ca, region, account, expected_role):
    from botocore.session import Session
    from botocore.config import Config
    return resolve_role_session(Session(), ca, region, account, expected_role,
                                Config(signature_version="v4", connect_timeout=3, read_timeout=5,
                                       proxies={}, retries={"total_max_attempts":1,"mode":"standard"}))


def s3_client(endpoint, ca, credentials, region="us-east-1"):
    from botocore.session import Session
    from botocore.config import Config
    return Session().create_client(
        "s3", region_name=region, endpoint_url=endpoint, verify=str(ca),
        aws_access_key_id=credentials["access_key"], aws_secret_access_key=credentials["secret_key"],
        aws_session_token=credentials.get("session_token"),
        config=Config(signature_version="s3v4", s3={"addressing_style":"path"},
                      connect_timeout=3, read_timeout=5, proxies={},
                      retries={"total_max_attempts":1, "mode":"standard"},
                      request_checksum_calculation="when_required",
                      response_checksum_validation="when_required"))


class Archive:
    def __init__(self, endpoint, tenant, ca, credential_file, days=_UNSET_DAYS, *, aws_region=None, aws_account=None,
                 aws_session_role=None):
        p = urlsplit(endpoint)
        require(p.scheme == "https" and p.hostname and p.port is not None
                and p.username is None and p.password is None and p.path in ("", "/")
                and not p.query and not p.fragment and endpoint.isascii()
                and all(33 <= ord(c) <= 126 for c in endpoint), "Configured HTTPS origin required")
        native = aws_region is not None or aws_account is not None
        if native:
            require(type(aws_region) is str and AWS_REGION.fullmatch(aws_region)
                    and type(aws_account) is str and AWS_ACCOUNT.fullmatch(aws_account)
                    and endpoint.rstrip("/") == "https://s3." + aws_region + ".amazonaws.com:443",
                    "Exact regional AWS S3 endpoint and expected account required")
        else:
            require(not (p.hostname == "amazonaws.com" or p.hostname.endswith(".amazonaws.com")
                         or p.hostname == "amazonaws.com.cn" or p.hostname.endswith(".amazonaws.com.cn")),
                    "Native AWS S3 requires explicit regional and account binding")
        if days is _UNSET_DAYS and not native:
            days = 30
        require(type(days) is int and 1 <= days <= 3650, "Invalid retention days")
        ca = Path(ca)
        require(ca.is_file() and not ca.is_symlink() and 0 < ca.stat().st_size <= 131072,
                "Invalid archive CA")
        require((credential_file is None) != (aws_session_role is None), "Choose exactly one archive credential source")
        require(aws_session_role is None or (native and type(aws_session_role) is str
                                             and AWS_ROLE.fullmatch(aws_session_role)),
                "SDK role authentication requires a native AWS profile")
        self.aws_account, self.aws_region = aws_account, aws_region
        self.tenant, self.bucket, self.days = label(tenant), bucket_name(tenant,aws_account), days
        self.sdk_role_verified = False
        if aws_session_role is None:
            auth = validated_credentials(decode(read_copy(credential_file)), native)
        else:
            auth = sdk_role_credentials(ca, aws_region, aws_account, aws_session_role)
            self.sdk_role_verified = True
        identity = {"origin":endpoint.rstrip("/"),"bucket":self.bucket,
                    "ca_sha256":digest(ca.read_bytes()),"days":days}
        if native:
            # A native account/region never shares a historical S3-compatible cursor.
            identity.update(aws_region=aws_region,aws_account=aws_account)
        self.target = digest(canonical(identity))
        self.client = s3_client(endpoint.rstrip("/"), ca, auth, aws_region or "us-east-1")

    def bucket_args(self):
        args = {"Bucket":self.bucket}
        account = getattr(self,"aws_account",None)
        if account is not None:
            args["ExpectedBucketOwner"] = account
        return args

    def check_bucket(self):
        args = self.bucket_args()
        region = getattr(self,"aws_region",None)
        if region is not None:
            # Explicit scoped GetBucketLocation avoids requiring ListBucket.
            observed = self.client.get_bucket_location(**args).get("LocationConstraint")
            if observed is None:
                observed = "us-east-1"
            elif observed == "EU":
                observed = "eu-west-1"
            require(observed == region, "Unexpected AWS bucket region")
        v = self.client.get_bucket_versioning(**args)
        lock = self.client.get_object_lock_configuration(**args).get("ObjectLockConfiguration", {})
        require(v.get("Status") == "Enabled" and lock.get("ObjectLockEnabled") == "Enabled",
                "Object versioning/lock not enabled")

    def put(self, key, raw, until):
        self.check_bucket()
        now = int(time())
        require(type(until) is int and now < until <= now + self.days * 86400,
                "Pending retention expired or exceeds configured duration")
        from botocore.exceptions import ClientError
        args = {**self.bucket_args(), "Key":key}
        try:
            result = self.client.put_object(
                **args, Body=raw, ContentType="application/json",
                ContentMD5=base64.b64encode(hashlib.md5(raw, usedforsecurity=False).digest()).decode("ascii"),
                Metadata={"sha256":digest(raw)}, IfNoneMatch="*",
                ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=utc(until))
        except ClientError as exc:
            if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 412:
                raise
            # A lost ACK may leave a committed object. Pin the observed version;
            # never replace an unexpected object or accept a mismatched body.
            result = self.client.head_object(**args)
        return self.verify(key, raw, until, version_id(result.get("VersionId")))

    def fetch_version(self, key, object_sha256, until, version):
        """Read only the pinned version, validate digest, metadata and live lock."""
        require(type(object_sha256) is str and HEX64.fullmatch(object_sha256)
                and type(until) is int and 0 < until <= 253402300799, "Invalid archive expectation")
        self.check_bucket()
        args = {**self.bucket_args(),"Key":key,"VersionId":version_id(version)}
        result = self.client.get_object(**args)
        with result["Body"] as body:
            observed = body.read(MAX_OBJECT + 1)
        require(result.get("VersionId") == version and type(result.get("ContentLength")) is int
                and 0 < len(observed) <= MAX_OBJECT and result["ContentLength"] == len(observed)
                and digest(observed) == object_sha256
                and result.get("Metadata",{}).get("sha256") == object_sha256,
                "Archive exact-version read-back mismatch")
        retention = self.client.get_object_retention(**args).get("Retention",{})
        observed_until = retention.get("RetainUntilDate")
        require(retention.get("Mode") == "COMPLIANCE" and isinstance(observed_until,datetime)
                and observed_until.tzinfo is not None and observed_until >= utc(until)
                and observed_until.timestamp() > time(), "Archive retention not verified")
        return observed, {"version_id":version,"object_sha256":object_sha256,
                          "retain_until":int(observed_until.timestamp())}

    def verify(self, key, raw, until, version):
        observed, receipt = self.fetch_version(key, digest(raw), until, version)
        require(observed == raw, "Archive exact-version content mismatch")
        return receipt


def receipt_digest(target, bucket, batch, version, object_sha256, requested_until):
    """Stable v1 receipt identity; retention extensions do not change it."""
    return digest(canonical({"target":target,"bucket":bucket,"batch":batch,
                             "version_id":version,"object_sha256":object_sha256,
                             "requested_until":requested_until}))


class ArchiveDelivery:
    def __init__(self, state):
        self.store = Store(state)
        with closing(self.store.connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS archive_deliveries(
                target TEXT NOT NULL, tenant TEXT NOT NULL, exporter TEXT NOT NULL,
                batch_id TEXT NOT NULL, first_seq INTEGER NOT NULL, last_seq INTEGER NOT NULL,
                event_count INTEGER NOT NULL, sha256 TEXT NOT NULL, requested_until INTEGER NOT NULL,
                version_id TEXT, object_sha256 TEXT, retain_until INTEGER, receipt_sha256 TEXT,
                PRIMARY KEY(target,tenant,exporter,batch_id),
                CHECK(first_seq > 0 AND last_seq >= first_seq AND event_count > 0),
                CHECK((receipt_sha256 IS NULL AND version_id IS NULL AND object_sha256 IS NULL AND retain_until IS NULL)
                   OR (receipt_sha256 IS NOT NULL AND version_id IS NOT NULL AND object_sha256 IS NOT NULL
                       AND retain_until >= requested_until)))""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS archive_pending_scope ON
                archive_deliveries(target,tenant,exporter) WHERE receipt_sha256 IS NULL""")

    @staticmethod
    def scope(client, exporter):
        require(type(client.target) is str and HEX64.fullmatch(client.target)
                and client.bucket == bucket_name(client.tenant,getattr(client,"aws_account",None)) and type(client.days) is int
                and 1 <= client.days <= 3650, "Invalid archive scope")
        return client.target, label(client.tenant), label(exporter)

    @staticmethod
    def payload(db, scope, record):
        rows = db.execute("""SELECT seq,event_id,body FROM records WHERE tenant=? AND exporter=?
            AND seq BETWEEN ? AND ? ORDER BY seq LIMIT ?""", (*scope[1:],record[1],record[2],MAX_BATCH+1)).fetchall()
        require(1 <= len(rows) <= MAX_BATCH, "Invalid archive batch")
        batch, raw = manifest(*scope[1:], rows)
        require(tuple(batch[k] for k in FIELDS) == tuple(record[:5]), "Archive pending batch mismatch")
        payload = canonical({"manifest":batch,"events":[decode(line) for line in raw.splitlines()]})
        require(len(payload) <= MAX_OBJECT, "Archive object budget")
        return batch, payload

    @staticmethod
    def receipt(client, batch, raw, until, observed):
        require(type(observed) is dict and set(observed) == {"version_id","object_sha256","retain_until"}
                and observed["object_sha256"] == digest(raw)
                and type(observed["retain_until"]) is int and observed["retain_until"] >= until
                and observed["retain_until"] > time(), "Invalid archive receipt")
        version_id(observed["version_id"])
        # Bind the durable minimum, not observed expiry (an authorized extension is valid).
        return receipt_digest(client.target,client.bucket,batch,observed["version_id"],digest(raw),until)

    def deliver(self, client, exporter, limit=MAX_BATCH):
        scope = self.scope(client, exporter)
        require(type(limit) is int and 1 <= limit <= MAX_BATCH, "Invalid archive batch limit")
        db = self.store.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            record = db.execute("""SELECT batch_id,first_seq,last_seq,event_count,sha256,requested_until
                FROM archive_deliveries WHERE target=? AND tenant=? AND exporter=? AND receipt_sha256 IS NULL""",scope).fetchone()
            if record is None:
                last = db.execute("""SELECT COALESCE(MAX(last_seq),0) FROM archive_deliveries
                    WHERE target=? AND tenant=? AND exporter=? AND receipt_sha256 IS NOT NULL""",scope).fetchone()[0]
                rows = db.execute("""SELECT seq,event_id,body FROM records WHERE tenant=? AND exporter=?
                    AND seq>? ORDER BY seq LIMIT ?""",(*scope[1:],last,limit)).fetchall()
                if not rows:
                    db.commit()
                    return {"status":"UP_TO_DATE","target":client.target}
                batch,_ = manifest(*scope[1:],rows)
                record = (*[batch[k] for k in FIELDS],int(time())+client.days*86400)
                require(db.execute("SELECT count(*) FROM archive_deliveries").fetchone()[0] < MAX_STORED,
                        "Archive ledger budget")
                db.execute("""INSERT INTO archive_deliveries
                    (target,tenant,exporter,batch_id,first_seq,last_seq,event_count,sha256,requested_until)
                    VALUES(?,?,?,?,?,?,?,?,?)""",scope+record)
            batch, raw = self.payload(db,scope,record)
            db.commit()
        finally:
            db.close()
        observed = client.put(object_key(exporter,record[0]),raw,record[5])
        receipt = self.receipt(client,batch,raw,record[5],observed)
        db = self.store.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            saved = db.execute("""SELECT version_id,object_sha256,retain_until,receipt_sha256 FROM archive_deliveries
                WHERE target=? AND tenant=? AND exporter=? AND batch_id=? AND first_seq=? AND last_seq=?
                AND event_count=? AND sha256=? AND requested_until=?""",scope+record).fetchone()
            require(saved is not None and (saved[3] is None or
                    (saved[0]==observed["version_id"] and saved[1]==observed["object_sha256"] and saved[3]==receipt)),
                    "Archive receipt ledger mismatch")
            db.execute("""UPDATE archive_deliveries SET version_id=?,object_sha256=?,retain_until=?,receipt_sha256=?
                WHERE target=? AND tenant=? AND exporter=? AND batch_id=? AND receipt_sha256 IS NULL""",
                (observed["version_id"],observed["object_sha256"],observed["retain_until"],receipt,*scope,record[0]))
            db.commit()
        finally:
            db.close()
        return {"status":"WORM_VERSION_VERIFIED",**batch,"target":client.target,"bucket":client.bucket,
                **observed,"receipt_sha256":receipt}

    def verify(self, client, exporter, batch_id):
        scope = self.scope(client,exporter)
        key = object_key(exporter,batch_id)
        db = self.store.connect()
        try:
            record = db.execute("""SELECT batch_id,first_seq,last_seq,event_count,sha256,requested_until,
                version_id,object_sha256,retain_until,receipt_sha256 FROM archive_deliveries
                WHERE target=? AND tenant=? AND exporter=? AND batch_id=? AND receipt_sha256 IS NOT NULL""",
                (*scope,batch_id)).fetchone()
            require(record is not None, "Unknown verified archive batch")
            batch,raw = self.payload(db,scope,record)
        finally:
            db.close()
        observed = client.verify(key,raw,record[5],record[6])
        require(observed["version_id"]==record[6] and observed["object_sha256"]==record[7]
                and observed["retain_until"]>=record[8]
                and self.receipt(client,batch,raw,record[5],observed)==record[9],
                "Archive saved receipt mismatch")
        return {"status":"WORM_VERSION_REVERIFIED",**batch,**observed,"receipt_sha256":record[9],
                "requested_until":record[5],"receipt_retain_until":record[8],
                "target":client.target,"bucket":client.bucket}


def target_preflight(client, exporter):
    # Explicit read-only calls, no Store or ArchiveDelivery construction and
    # no attempt to infer write authorization from bucket metadata.
    ArchiveDelivery.scope(client,exporter)
    client.check_bucket()
    native = getattr(client,"aws_account",None) is not None
    return {"status":"ARCHIVE_TARGET_METADATA_VERIFIED","scope":"read-only-target-metadata",
            "target":client.target,"native_aws_profile":native,
            "bucket_versioning_enabled":True,"object_lock_enabled":True,
            "expected_aws_owner_and_region_checked":native,
            "expected_aws_role_verified":getattr(client,"sdk_role_verified",False),
            "write_authorization_verified":False,"object_retention_verified":False,
            "budget_verified":False,"remote_pilot_accepted":False,"production_acceptance":False}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("endpoint","tenant","exporter","ca"):
        p.add_argument("--"+name,required=True)
    auth=p.add_mutually_exclusive_group(required=True)
    auth.add_argument("--credential-file")
    auth.add_argument("--aws-session-role",help="Verify a temporary SDK session against this exact AWS role name")
    p.add_argument("--state")
    p.add_argument("--days",type=int,action="append",help="Explicit COMPLIANCE retention days for native AWS writes")
    p.add_argument("--aws-region")
    p.add_argument("--aws-account")
    p.add_argument("--limit",type=int)
    action=p.add_mutually_exclusive_group()
    action.add_argument("--verify-batch")
    action.add_argument("--check-target",action="store_true",help="Read-only bucket metadata check, without local state")
    a = p.parse_args(argv)
    if a.check_target and (a.state is not None or a.limit is not None):
        p.error("--check-target must not specify --state or --limit")
    if not a.check_target and not a.state:
        p.error("--state is required for delivery or batch verification")
    if a.verify_batch is not None and a.limit is not None:
        p.error("--verify-batch must not specify --limit")
    if a.days is not None and len(a.days) != 1:
        p.error("Specify --days only once")
    native = a.aws_region is not None or a.aws_account is not None
    if native and not a.check_target and a.verify_batch is None and a.days is None:
        p.error("Native AWS delivery requires explicit --days for COMPLIANCE retention")
    days = a.days[0] if a.days else 30
    try:
        c = Archive(a.endpoint,a.tenant,a.ca,a.credential_file,days,aws_region=a.aws_region,
                    aws_account=a.aws_account,aws_session_role=a.aws_session_role)
        if a.check_target:
            result=target_preflight(c,a.exporter)
        else:
            ledger=ArchiveDelivery(a.state)
            result=(ledger.verify(c,a.exporter,a.verify_batch) if a.verify_batch is not None
                    else ledger.deliver(c,a.exporter,MAX_BATCH if a.limit is None else a.limit))
        print(json.dumps(result,sort_keys=True))
        return 0
    except Exception:  # CLI never prints storage credentials or remote error payloads.
        print("Archive operation failed; no unverified cursor advancement.",file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
