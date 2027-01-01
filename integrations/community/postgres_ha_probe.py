"""Read-only, bounded PostgreSQL replica readiness probe.

The operator supplies independently authorized endpoints and TLS trust files.
A successful sample is not proof of physical fault domains, fencing, failover,
RPO/RTO, independent review or production availability. No state is changed.
"""
import argparse
from dataclasses import dataclass
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

from gate_core import GateError

ROLE="agentic_ha_observer"
MAX_LAG=1024**3
TLS={"TLSv1.2","TLSv1.3"}
SQL="""SELECT json_build_object(
 'role',current_user,
 'observer_safe', (SELECT NOT(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
                   FROM pg_roles WHERE rolname=current_user)
       AND NOT has_schema_privilege(current_user,'agentic','USAGE'),
 'read_only',current_setting('transaction_read_only'),
 'in_recovery',pg_is_in_recovery(),
 'sync_commit',current_setting('synchronous_commit'),
 'system_id',(SELECT system_identifier::text FROM pg_control_system()),
 'tls',(SELECT json_build_object('ssl',ssl,'version',version) FROM pg_stat_ssl WHERE pid=pg_backend_pid()),
 'wal_lsn',CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn()::text ELSE pg_current_wal_flush_lsn()::text END,
 'senders',COALESCE((SELECT json_agg(senders) FROM
   (SELECT r.application_name,r.state,r.sync_state,s.ssl,s.version FROM pg_stat_replication r
    LEFT JOIN pg_stat_ssl s ON s.pid=r.pid ORDER BY r.application_name LIMIT 17) senders),'[]'::json),
 'receiver',(SELECT json_build_object('status',status,'sender_host',sender_host,'sender_port',sender_port)
             FROM pg_stat_wal_receiver));"""
FIELDS={"role","observer_safe","read_only","in_recovery","sync_commit","system_id","tls",
        "wal_lsn","senders","receiver"}


def require(condition,message):
    if not condition:
        raise GateError(message)


def host(value):
    require(type(value) is str and value.isascii() and 0<len(value)<=253,"Invalid endpoint hostname")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        require(all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",x)
                    for x in value.split(".")),"Invalid endpoint hostname")
        return value.lower()


def port(value):
    require(type(value) is int and 1<=value<=65535,"Invalid endpoint port")
    return value


def lsn(value):
    require(type(value) is str and re.fullmatch(r"[0-9A-F]{1,8}/[0-9A-F]{1,8}",value),
            "Invalid observed WAL LSN")
    high,low=value.split("/")
    return (int(high,16)<<32)|int(low,16)


def regular(path,private):
    p=Path(path).absolute()
    require(p.resolve(strict=True)==p,"Symlink endpoint credential/CA")
    meta=p.stat()
    require(stat.S_ISREG(meta.st_mode) and 0<meta.st_size<=131072,"Invalid endpoint credential/CA")
    if private:
        parent=p.parent.stat()
        require(meta.st_uid==os.geteuid() and not meta.st_mode&0o077 and meta.st_nlink==1
                and parent.st_uid==os.geteuid() and not parent.st_mode&0o077 and meta.st_size<=4096,
                "Unsafe observer password file")
    return str(p)


@dataclass(frozen=True)
class Endpoint:
    hostname: str
    port: int
    ca: str
    pgpass: str

    def identity(self):
        return host(self.hostname),port(self.port)

    def environment(self):
        hostname,number=self.identity()
        return {"PATH":os.defpath,"PGHOST":hostname,"PGPORT":str(number),"PGDATABASE":"postgres",
                "PGUSER":ROLE,"PGPASSFILE":regular(self.pgpass,True),"PGSSLROOTCERT":regular(self.ca,False),
                "PGSSLMODE":"verify-full","PGGSSENCMODE":"disable","PGCONNECT_TIMEOUT":"3",
                "PGOPTIONS":"-c default_transaction_read_only=on -c statement_timeout=5000 -c lock_timeout=2000 -c search_path=pg_catalog"}


def snapshot(psql,endpoint):
    result=subprocess.run([psql,"-X","-qAt","-w","-v","ON_ERROR_STOP=1"],input=SQL.encode("ascii"),
                          env=endpoint.environment(),capture_output=True,timeout=8)
    require(result.returncode==0 and 0<len(result.stdout)<=16384,"Observer query failed")
    return json.loads(result.stdout.decode("utf-8"))


def check_snapshot(value,recovery):
    require(type(value) is dict and set(value)==FIELDS and value["role"]==ROLE
            and value["observer_safe"] is True and value["read_only"]=="on"
            and value["in_recovery"] is recovery,"Unexpected observer identity or database role")
    tls=value["tls"]
    require(type(tls) is dict and tls.get("ssl") is True and tls.get("version") in TLS,
            "Observer TLS not verified")
    system_id=value["system_id"]
    require(type(system_id) is str and re.fullmatch(r"[1-9][0-9]{0,19}",system_id)
            and int(system_id)<2**64,"Invalid database system identity")
    require(type(value["senders"]) is list and len(value["senders"])<=16,"Replication sender budget")
    lsn(value["wal_lsn"])


def assess(primary,standby,application,sender_host,sender_port,max_lag_bytes):
    require(type(application) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,63}",application)
            and type(max_lag_bytes) is int and 0<=max_lag_bytes<=MAX_LAG,"Invalid probe policy")
    sender_host=host(sender_host);sender_port=port(sender_port)
    check_snapshot(primary,False);check_snapshot(standby,True)
    require(primary["system_id"]==standby["system_id"] and primary["receiver"] is None,
            "Different cluster identity or cascading writer")
    require(primary["sync_commit"]=="remote_apply","Observer does not observe remote_apply")
    require(all(type(row) is dict for row in primary["senders"]),"Invalid WAL sender sample")
    matching=[r for r in primary["senders"] if r.get("application_name")==application]
    require(len(matching)==1,"Expected synchronous sender not uniquely observed")
    row=matching[0]
    require(row.get("state")=="streaming" and row.get("sync_state")=="sync"
            and row.get("ssl") is True and row.get("version") in TLS,"Synchronous TLS WAL sender not observed")
    receiver=standby["receiver"]
    require(type(receiver) is dict and receiver.get("status")=="streaming"
            and host(receiver.get("sender_host"))==sender_host and port(receiver.get("sender_port"))==sender_port,
            "WAL receiver does not match configured upstream")
    # Samples are sequential: the standby may legitimately be ahead of the earlier writer sample.
    lag=max(0,lsn(primary["wal_lsn"])-lsn(standby["wal_lsn"]))
    require(lag<=max_lag_bytes,"Observed WAL replay lag exceeds policy")
    return {"status":"OBSERVED_SYNCHRONOUS_REPLICATION","scope":"read-only sequential sample; fault domains and availability not established",
            "cluster_sha256":sha256(primary["system_id"].encode("ascii")).hexdigest(),
            "observed_replay_lag_bytes":lag,"max_lag_bytes":max_lag_bytes,
            "writer_tls":True,"standby_tls":True,"wal_sender_tls":True,"remote_apply_observed":True}


def probe(primary,standby,application,sender_host,sender_port=5432,max_lag_bytes=16*1024**2):
    require(primary.identity()!=standby.identity(),"Distinct database endpoints required")
    # Validate both endpoint policies before any connection.
    primary.environment();standby.environment()
    psql=shutil.which("psql")
    require(psql is not None,"PostgreSQL client unavailable")
    return assess(snapshot(psql,primary),snapshot(psql,standby),application,sender_host,sender_port,max_lag_bytes)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("primary","standby"):
        parser.add_argument("--"+name+"-host",required=True)
        parser.add_argument("--"+name+"-port",type=int,default=5432)
        parser.add_argument("--"+name+"-ca",required=True)
        parser.add_argument("--"+name+"-pgpass",required=True)
    parser.add_argument("--application",required=True)
    parser.add_argument("--sender-host",required=True)
    parser.add_argument("--sender-port",type=int,default=5432)
    parser.add_argument("--max-lag-bytes",type=int,default=16*1024**2)
    a=parser.parse_args(argv)
    try:
        primary=Endpoint(a.primary_host,a.primary_port,a.primary_ca,a.primary_pgpass)
        standby=Endpoint(a.standby_host,a.standby_port,a.standby_ca,a.standby_pgpass)
        print(json.dumps(probe(primary,standby,a.application,a.sender_host,a.sender_port,a.max_lag_bytes),sort_keys=True))
        return 0
    except Exception:
        # No remote SQL errors, raw addresses, role credentials or catalog contents.
        print("PostgreSQL readiness probe failed; no mutation attempted.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
