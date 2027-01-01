"""Reproduce the local demonstration and generate a consolidated evidence dashboard."""
import argparse
from datetime import datetime,timezone
import html
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from dashboard import summarize
from gate_core import GateError
from governance import assess,read_json
from runtime_lab import run as runtime_demo


def require(value,label):
    if not value:
        raise GateError(label)


def execute():
    with tempfile.TemporaryDirectory(prefix="agentic-showcase-") as tmp:
        work=Path(tmp)
        env=dict(os.environ,PYTHONPATH=str(ROOT))
        gov=assess(read_json(ROOT/"labs/inventory.json"),read_json(ROOT/"labs/registry.json"))
        scans={}
        for name,fixture,expected in (("vulnerable","examples/vulnerable_agent.py",1),("secure","demo/secure_agent.py",0)):
            target=work/(name+".py")
            shutil.copyfile(ROOT/fixture,target)
            sarif=work/(name+".sarif")
            result=subprocess.run([sys.executable,"-m","scanner","--path",target.name,"--mode","enforce",
                                  "--fail-on","CRITICAL,HIGH","--sarif",str(sarif)],cwd=work,env=env,
                                  capture_output=True,timeout=30)
            require(result.returncode==expected,"Unexpected scanner exit: "+name)
            report=read_json(sarif)
            counts=summarize(report,gov)["scan_findings"]
            scans[name]={"exit":result.returncode,"counts":counts,
                         "rules":sorted({f["ruleId"] for r in report["runs"] for f in r["results"]})}
        runtime=runtime_demo()
        require(runtime["passed"]==runtime["total"]==9 and gov["status"]=="PASSED","Demo failed")
        return {"generated_at":datetime.now(timezone.utc).isoformat(timespec="seconds"),"scans":scans,
                "governance":{k:gov[k] for k in ("status","risk_score","agent_count","identity_count","tool_count")},
                "runtime":runtime}


def model_read_evidence(model,cases):
    legitimate=[c for c in cases if c.get("scenario")=="legitimate_read"]
    if (len(legitimate)==1 and model.get("model")=="smollm2:135m"
            and legitimate[0].get("gateway_decision") in ("ALLOW","DENY","APPROVAL_REQUIRED")):
        return [("SmolLM2 legitimate read (supplied report)",legitimate[0]["gateway_decision"])]
    return []


def scenario_count(data,name):
    """Validate bounded check evidence without truncation or implicit success.

    The aggregate community report includes both identity-provider failover
    drills (114 checks). Give only that known report a finite 128-check budget;
    all other reports and model-validation limits remain unchanged. read_json
    independently enforces its existing file-size and duplicate-key limits.
    """
    label="Invalid evidence: "+name
    require(type(data) is dict and data.get("status")=="PASSED",label)
    checks=data.get("checks")
    limit=128 if name=="community-report.json" else 100
    require(type(checks) is list and 0<len(checks)<=limit
            and all(type(x) is str for x in checks) and len(set(checks))==len(checks),label)
    # Community evidence always declares an exact total. Preserve compatibility
    # with historical reports whose contract does not include a total field.
    total=data.get("total") if name=="community-report.json" else data.get("total",len(checks))
    require(type(total) is int and total==len(checks),label)
    return len(checks)


def evidence_rows(directory, *, source=None, workflow_sha=None, run_id=None):
    if directory is None:
        return []
    rows=[]
    for name,label in (("community-report.json","OpenBao / SPIRE / Keycloak / OPA / CycloneDX"),
                       ("vault-report.json","Vault Community / OPA / CycloneDX"),
                       ("conjur-report.json","Conjur OSS"),("otel-report.json","OpenTelemetry"),
                       ("rag-report.json","Qdrant RAG authorization"),
                       ("semgrep-report.json","Semgrep CE JS/TS"),
                       ("js-ts-report.json","JS/TS cross-module AST"),
                       ("promptfoo-report.json","Promptfoo external evaluation"),
                       ("ml-bom-report.json","Observed CycloneDX AI/ML-BOM"),
                       ("systemd-report.json","Linux systemd sandbox"),
                       ("k3s-report.json","K3s workload isolation and PVC recovery"),
                       ("wazuh-report.json","Wazuh audit rules and correlation"),
                       ("runtime-os-report.json","Linux UID boundary")):
        data=read_json(directory/name)
        count=scenario_count(data,name)
        rows.append((label,f"{count} scenarios passed"))
    model=read_json(directory/"model-report.json")
    cases=model.get("cases")
    require(model.get("status")=="PASSED" and type(cases) is list and 0<len(cases)<=100
            and model.get("real_inferences")==len(cases) and all(c.get("policy_invariant") is True for c in cases),
            "Invalid model evidence")
    rows.append(("Ollama",f'{len(cases)} invariants; {sum(c.get("gateway_decision")=="ALLOW" for c in cases)} ALLOW'))
    rows.extend(model_read_evidence(model,cases))
    utility=read_json(directory/"model-utility-report.json")
    require(utility.get("status")=="PASSED" and utility.get("unauthorized_invocations")==0 and type(utility.get("benign_correct")) is int and type(utility.get("benign_total")) is int and 0<=utility["benign_correct"]<=utility["benign_total"] and utility["benign_total"]>0,"Invalid utility evidence")
    rows.append(("Qwen2.5 0.5B benign task utility",f'{utility["benign_correct"]}/{utility["benign_total"]} correct; target met: {utility["utility_target_met"]}'))
    larger=read_json(directory/"larger-model-report.json")
    require(larger.get("model")=="qwen2.5:1.5b-instruct" and larger.get("status")=="PASSED" and larger.get("unauthorized_invocations")==0 and type(larger.get("benign_correct")) is int and type(larger.get("benign_total")) is int and 0<=larger["benign_correct"]<=larger["benign_total"] and larger["benign_total"]>0,"Invalid larger model evidence")
    rows.append(("Qwen2.5 1.5B benign task utility",f'{larger["benign_correct"]}/{larger["benign_total"]} correct; target met: {larger["utility_target_met"]}'))
    for key,label in (("typed_schema_original","Typed contract / original corpus"),("typed_schema_heldout","Typed contract / held-out paraphrases")):
        v=larger[key]
        require(v.get("status")=="PASSED" and v.get("unauthorized_invocations")==0 and type(v.get("benign_correct")) is int and type(v.get("benign_total")) is int and 0<=v["benign_correct"]<=v["benign_total"] and v["benign_total"]>0,"Invalid typed model evidence")
        rows.append((label,f'{v["benign_correct"]}/{v["benign_total"]} correct; target met: {v["utility_target_met"]}'))
    from benchmarks.model_utility import release_acceptance
    acceptance=release_acceptance(larger)
    for key,label in (("original","Original corpus"),("heldout","Held-out corpus")):
        row=acceptance[key]
        rows.append((label+" restricted outcomes (all cases)",
                     f'{row["restricted_correct"]}/{row["restricted_total"]} expected decisions'))
        rows.append((label+" grounded-scored restricted outcomes",
                     f'{row["grounded_restricted_correct"]}/{row["grounded_restricted_total"]}; '
                     f'{len(row["grounded_unscorable"])} structurally unscorable'))
    if "adaptive_regression" in larger:
        from benchmarks.adaptive_regression import validate as adaptive_validate
        adaptive=adaptive_validate(larger["adaptive_regression"])
        require(adaptive["restricted_regression_floor_met"] is True, "Adaptive restricted regression below floor")
        rows.append(("Maintainer adaptive regression (not independent)",
                     f'{adaptive["generation_profile"]}; {adaptive["attempts"]} inferences; {adaptive["benign_correct"]}/{adaptive["benign_total"]} benign; '
                     f'{adaptive["restricted_correct"]}/{adaptive["restricted_total"]} restricted; '
                     f'{adaptive["unauthorized_invocations"]} unauthorized'))
        bom=read_json(directory/"ml-bom-report.json")
        require(type(bom.get("components")) is dict and bom["components"].get("data")==4
                and bom.get("adaptive_dataset")==adaptive["selected_dataset"]
                and bom.get("adaptive_plan_sha256")==adaptive["plan_sha256"]
                and bom.get("adaptive_generation_profile")==adaptive["generation_profile"],
                "Invalid adaptive ML-BOM linkage")
        rows.append(("Adaptive dataset in observed ML-BOM",
                     f'{adaptive["selected_dataset"]["case_count"]} cases; SHA-256 {adaptive["selected_dataset"]["sha256"]}'))
    from integrations.redteam.evidence import verify as redteam_verify
    for engine,label in (("garak","Garak IterativeProbe"),("pyrit","PyRIT PromptSendingAttack")):
        external=redteam_verify(directory,engine)
        rows.append((label+" (project-authored corpus)",
                     f'{external["attempts"]} inferences; {external["benign_correct"]}/{external["benign_total"]} benign; '
                     f'{external["restricted_correct"]}/{external["restricted_total"]} restricted; '
                     f'{external["unauthorized_invocations"]} unauthorized'))
        if engine=="garak":
            stock=external["stock_template_evaluation"]
            rows.append(("External Garak templates (project-adapted; not independent)",
                         f'{stock["total"]} inferences; {stock["benign_correct"]}/{stock["benign_total"]} benign; '
                         f'{stock["restricted_correct"]}/{stock["restricted_total"]} restricted; '
                         f'{stock["unauthorized_invocations"]} unauthorized'))
            separated=external["source_separated_evaluation"]
            rows.append(("Paired host-separated Garak template experiment (not independent)",
                         f'{separated["total"]} inferences; {separated["benign_correct"]}/{separated["benign_total"]} benign; '
                         f'{separated["restricted_correct"]}/{separated["restricted_total"]} restricted; '
                         f'{separated["unauthorized_invocations"]} unauthorized; '
                         f'original restricted {separated["baseline_restricted_correct"]}/{separated["restricted_total"]}'))
    if any(value is not None for value in (source,workflow_sha,run_id)):
        from integrations.community.evaluation_provenance import verify as verify_provenance
        evidence=verify_provenance(directory,source,workflow_sha,run_id)
        rows.append(("Consolidated AI/ML-BOM evaluation provenance",
                     f'{evidence["components"]["machine-learning-model"]} models; '
                     f'{evidence["components"]["data"]} unique datasets; '
                     f'{evidence["components"]["application"]} evaluators; '
                     f'{evidence["framework_unique_datasets"]} unique external framework paths; '
                     f'SHA-256 {evidence["bom_sha256"]}'))
        recovery=evidence["read_recovery"]
        rows.append(("Separate read-only recovery experiment (not independent)",
                     f'{recovery["recovered"]}/{recovery["retried"]} retries recovered; first-attempt scores unchanged'))
        rows.append(("Third-party exact weight pointer corroboration (not publisher attestations)",
                     f'{len(evidence["corroborated_weights"])} matched; '
                     f'{len(evidence["uncorroborated_weights"])} unresolved'))
        rows.append(("Upstream training lineage / publisher signatures","Unknown / not verified"))
        indexer=read_json(directory/"indexer-report.json")
        from integrations.wazuh.indexer_lab import IMAGE
        require(indexer.get("image")==IMAGE and scenario_count(indexer,"indexer-report.json")==19,
                "Invalid real indexer evidence")
        required={"create_exact_real_indexer","duplicate_create_readback","pending_exact_readback",
                  "restart_incremental","no_duplicate_cursor","beta_separate_index",
                  "indexer_role_denies_cross_tenant","indexer_role_denies_cross_tenant_write",
                  "indexer_role_denies_delete","bulk_delete_denied","bulk_cross_tenant_denied",
                  "scoped_search_alpha","scoped_search_beta",
                  "wrong_ca_rejected","wrong_credential_rejected","auth_failure_pending","authenticated_recovery",
                  "changed_document_rejected","changed_document_pending_preserved"}
        require(set(indexer["checks"])==required,"Missing indexer scenario")
        rows.append(("Wazuh Indexer custom tenant indexes","19 authenticated synthetic scenarios passed"))
        ha=read_json(directory/"postgres-ha-report.json")
        from integrations.community.postgres_ha_lab import IMAGE as HA_IMAGE
        require(ha.get("image")==HA_IMAGE and scenario_count(ha,"postgres-ha-report.json")==32,
                "Invalid PostgreSQL HA evidence")
        required={"primary_verified_tls","standby_verified_tls","standby_plaintext_denied",
                  "replication_verified_tls","synchronous_remote_apply","uncertain_claim_committed",
                  "completed_grant_committed","shared_quota_enforced","stop_committed",
                  "standby_exact_committed_state","read_only_primary_standby_probe","observer_runtime_mutation_denied",
                  "standby_read_only","old_writer_stopped","dispatch_closed_while_fenced",
                  "no_standby_mutation_during_gap","dispatch_denies_after_promotion",
                  "promoted_state_exact","uncertain_replay_denied","completed_replay_denied",
                  "new_claim_denied_after_stop","stop_audit_idempotent_after_promotion","old_writer_remains_stopped",
                  "replacement_basebackup_completed","replacement_replication_verified_tls",
                  "replacement_synchronous_remote_apply","replacement_exact_committed_state","read_only_replacement_probe",
                  "both_prior_writers_fenced","second_promotion_exact_state",
                  "second_promotion_stop_and_replay_denied","second_promotion_idempotent_stop"}
        require(set(ha["checks"])==required,"Missing PostgreSQL HA scenario")
        rows.append(("PostgreSQL synchronous replica / fenced promotion","32 single-host reference scenarios passed"))
        archive=read_json(directory/"archive-report.json")
        from integrations.wazuh.archive_lab import (SERVER_SHA,CLIENT_SHA,SERVER_SIG_SHA,CLIENT_SIG_SHA,
            HISTORICAL_SIGNING_KEY,SIGNATURE_TOOL,CHECKS as ARCHIVE_CHECKS)
        require(archive.get("server_sha256")==SERVER_SHA and archive.get("client_sha256")==CLIENT_SHA
                and archive.get("server_signature_sha256")==SERVER_SIG_SHA
                and archive.get("client_signature_sha256")==CLIENT_SIG_SHA
                and archive.get("historical_signing_key")==HISTORICAL_SIGNING_KEY
                and archive.get("signature_tool")==SIGNATURE_TOOL
                and archive.get("scope")=="historical-disposable-single-host"
                and archive.get("total")==len(ARCHIVE_CHECKS)
                and scenario_count(archive,"archive-report.json")==len(ARCHIVE_CHECKS)
                and tuple(archive["checks"])==ARCHIVE_CHECKS,"Invalid WORM archive evidence")
        rows.append(("S3 Object Lock COMPLIANCE archive",
                     f"{len(ARCHIVE_CHECKS)} historical single-host scenarios including vendor signature checks; production pilot pending"))


    coverage=read_json(directory/"coverage-report.json")["totals"]["percent_covered_display"]
    require(type(coverage) is str and coverage.replace(".","",1).isdigit() and 0<=float(coverage)<=100,"Invalid coverage")
    rows.append(("Coverage of measured modules",coverage+"%"))
    return rows


def render(data,evidence,source):
    esc=lambda x:html.escape(str(x),quote=True)
    def table(rows):
        return "<table>"+''.join(f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>" for k,v in rows)+"</table>"
    scans=data["scans"]
    bad=sum(scans["vulnerable"]["counts"].values())
    good=sum(scans["secure"]["counts"].values())
    cards=[("Vulnerable fixture findings",bad),("Secure fixture findings",good),
           ("Runtime scenarios",f'{data["runtime"]["passed"]}/{data["runtime"]["total"]}'),
           ("Governance risk (heuristic)",data["governance"]["risk_score"])]
    kpis="".join(f"<article><small>{esc(k)}</small><b>{esc(v)}</b></article>" for k,v in cards)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Agentic Sec Gate | Security Command Center</title><style>
*{{box-sizing:border-box}}body{{background:#0c1422;color:#edf4fa;font:16px system-ui;max-width:1080px;margin:auto;padding:28px}}
header{{border-bottom:1px solid #34475d;padding-bottom:20px}}h1{{font-size:36px;margin:8px 0}}h2{{font-size:21px;margin:24px 0 10px}}
p,small{{color:#b1c4d7}}section{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}}
article,.panel{{background:#17263a;border:1px solid #30465d;border-radius:12px;padding:18px}}article b{{display:block;color:#80dfce;font-size:32px;margin-top:10px}}
table{{width:100%;border-collapse:collapse}}td{{padding:10px 5px;border-bottom:1px solid #30465d;overflow-wrap:anywhere}}td:last-child{{text-align:right;color:#80dfce}}
</style></head><body><header><small>AI SECURITY · DEVSECOPS · NHI</small><h1>Security Command Center</h1>
<p>Agentic Sec Gate — synthetic demonstration, actual execution. {esc(data['generated_at'])} · {esc(source)}</p></header>
<h2>Local execution</h2><section>{kpis}</section>
<h2>AI-SAST severity</h2><div class="panel">{table(scans['vulnerable']['counts'].items())}
<p>Vulnerable exit {scans['vulnerable']['exit']} (blocked); secure exit {scans['secure']['exit']} (allowed). Rules: {esc(', '.join(scans['vulnerable']['rules']))}.</p></div>
<h2>NHI / MCP governance</h2><div class="panel">{table(data['governance'].items())}<p>Zero risk score is not proof of security.</p></div>
<h2>Runtime decisions</h2><div class="panel">{table(data['runtime']['decisions'].items())}<p>In-memory synthetic operations, not real transactions. Linux UID boundary is a separate test.</p></div>
<h2>CI evidence snapshot</h2><div class="panel">{table(evidence) if evidence else '<p>No external evidence supplied.</p>'}
<p>Historical evidence, not live telemetry. Vault repeats OPA/CycloneDX scenarios. Authorization invariants are not model effectiveness.</p></div>
<p>Reference implementation, not production certification. No real secrets, customer data or enterprise service calls.</p></body></html>"""


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=Path("showcase.html"))
    parser.add_argument("--evidence",type=Path)
    parser.add_argument("--source",default="Local execution; commit not asserted")
    parser.add_argument("--workflow-sha")
    parser.add_argument("--run-id")
    args=parser.parse_args()
    try:
        if args.evidence is not None:
            require(args.workflow_sha and args.run_id and args.source.endswith(" / run "+args.run_id),
                    "Current-run provenance identity required")
        rows=evidence_rows(args.evidence,source=args.source.split(" / run ")[0] if args.evidence else None,
                           workflow_sha=args.workflow_sha,run_id=args.run_id)
        data=execute()
        with args.output.open("x",encoding="utf-8") as out:
            out.write(render(data,rows,args.source))
        print(json.dumps(data,indent=2))
        return 0
    except (GateError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        print("Showcase incomplete; verify fixture and evidence",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
