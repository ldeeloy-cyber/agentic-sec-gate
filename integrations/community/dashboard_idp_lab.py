"""Real Keycloak token introspection and local durable Command Center acceptance.

Called only while the existing disposable TLS Keycloak lab is running.
Never expose token/subject/credential values or raw IdP responses in evidence.
"""
import sqlite3

from enterprise_dashboard import DurableReports, Introspector, recovery_copy
from gate_core import GateError

SARIF = {"version":"2.1.0","runs":[{"results":[{"properties":{"severity":"HIGH"}}]}]}
GOVERNANCE = {"schema_version":1,"status":"PASSED","risk_score":0,
              "counts":{"HIGH":0,"MEDIUM":0},"agent_count":1,"identity_count":2,"tool_count":3}


def acceptance(path, issuer, cert, credential, finance_token, other_token, foreign_audience_token, check):
    endpoint=issuer+"/protocol/openid-connect/token/introspect"
    kwargs={"ca_file":str(cert)}
    auth=Introspector(issuer,endpoint,"agentic-dashboard","agentic-dashboard",credential,**kwargs)
    finance=auth.authenticate(finance_token)
    other=auth.authenticate(other_token)
    check("dashboard_real_keycloak_subjects",finance is not None and other is not None and finance!=other)
    check("dashboard_wrong_audience_denied",auth.authenticate(foreign_audience_token) is None)
    check("dashboard_modified_token_denied",auth.authenticate(finance_token.rsplit(".",1)[0]+".AAAA") is None)
    untrusted=Introspector(issuer,endpoint,"agentic-dashboard","agentic-dashboard",credential)
    check("dashboard_untrusted_ca_denied",untrusted.authenticate(finance_token) is None)
    dbdir=path/"dashboard";dbdir.mkdir(mode=0o700)
    dbpath=dbdir/"reports.db"
    store=DurableReports(dbpath,issuer,auth)
    # Trusted lab operator provisions the two verified synthetic account
    # subjects offline. The HTTP access path never provisions membership.
    store.provision("alpha",finance,"viewer",SARIF,GOVERNANCE)
    store.provision("beta",other,"admin",SARIF,GOVERNANCE)
    check("dashboard_real_token_rbac_positive",store.access(finance_token,"alpha")["scan_total"]==1 and
          store.access(other_token,"beta","admin")["scan_total"]==1)
    check("dashboard_real_token_cross_tenant_denied",store.access(finance_token,"beta") is None and
          store.access(other_token,"alpha") is None)
    check("dashboard_real_token_role_denied",store.access(finance_token,"alpha","admin") is None)
    restarted=DurableReports(dbpath,issuer,auth)
    check("dashboard_durable_restart",restarted.access(finance_token,"alpha")["scan_total"]==1)
    # Snapshot prior to revocation to prove recovery cannot resurrect grants.
    snap=dbdir/"snapshot.db"
    backup=recovery_copy(dbpath,snap)
    check("dashboard_backup_private",snap.stat().st_mode & 0o777 == 0o600 and len(backup["sha256"])==64)
    check("dashboard_membership_revocation",restarted.revoke("alpha",finance) and
          store.access(finance_token,"alpha") is None)
    with sqlite3.connect(dbpath) as db:
        rows=db.execute("SELECT decision,actor_hash FROM access_events ORDER BY event_id").fetchall()
        check("dashboard_audit_decisions", [r[0] for r in rows]==
              ["ALLOW","ALLOW","DENY","DENY","DENY","ALLOW","DENY"] and
              all(type(r[1]) is str and len(r[1])==64 for r in rows))
    recovered_path=dbdir/"restored.db"
    try:
        recovery_copy(snap,recovered_path,expected_sha256="0"*64)
    except GateError:
        check("dashboard_backup_digest_denied",not recovered_path.exists())
    else:
        raise GateError("Incorrect snapshot digest accepted")
    outcome=recovery_copy(snap,recovered_path,expected_sha256=backup["sha256"])
    recovered=DurableReports(recovered_path,issuer,auth)
    check("dashboard_restore_no_stale_grants",outcome["membership_reprovision_required"] and
          recovered.access(finance_token,"alpha") is None and recovered.access(other_token,"beta") is None)
    with sqlite3.connect(recovered_path) as db:
        check("dashboard_restore_evidence",db.execute("SELECT count(*) FROM reports").fetchone()==(2,) and
              db.execute("SELECT count(*) FROM access_events").fetchone()==(8,))
    recovered.provision("beta",other,"admin",SARIF,GOVERNANCE)
    check("dashboard_restore_reprovision_only",recovered.access(other_token,"beta","admin")["scan_total"]==1 and
          recovered.access(finance_token,"alpha") is None)
    # Check a still-authorized principal after the real provider process exits.
    # The same bearer token cannot keep granting access through a local cache.
    def after_shutdown():
        check("dashboard_live_idp_outage_denied",restarted.access(other_token,"beta","admin") is None)
    return after_shutdown
