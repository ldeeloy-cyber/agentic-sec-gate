"""Actual community integration tests. Only a disposable loopback OpenBao instance.

No external credentials, real data, production endpoints, or secret values in output.
Root initialization and revocation are restricted to the temporary lab instance.
"""
import argparse
import copy
import functools
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, build_opener, HTTPSHandler, ProxyHandler
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from gate_core import GateError
from governance import assess, cyclone_inventory, read_json
from providers import vault_entity, https_json, NoRedirect


def verify(condition, label):
    if not condition:
        raise GateError("Community acceptance failed: " + label)


def run_cli(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, timeout=30, **kw)


def opa_decision(binary, policy, value):
    result = run_cli([binary, "eval", "--strict-builtin-errors", "--stdin-input",
                      "--format", "json", "--data", str(policy), "data.agentic.community.allow"],
                     input=json.dumps(value), text=True)
    answer = json.loads(result.stdout)["result"]
    verify(len(answer) == 1 and len(answer[0]["expressions"]) == 1, "OPA response shape")
    decision = answer[0]["expressions"][0]["value"]
    verify(type(decision) is bool, "OPA decision type")
    return decision


def run(bao, opa, cdx, spire_server=None, spire_agent=None, keycloak=None):
    cases = []
    def check(label, condition):
        verify(condition, label)
        cases.append(label)

    with tempfile.TemporaryDirectory(prefix="agentic-community-") as tmp:
        root = Path(tmp)
        cert, key = root/"cert.pem", root/"key.pem"
        run_cli(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                 "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                 "-keyout",str(key),"-out",str(cert)])
        key.chmod(0o600)
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            port = s.getsockname()[1]
        base = f"https://127.0.0.1:{port}"
        cfg = root/"server.hcl"
        cfg.write_text('disable_mlock = true\nstorage "inmem" {}\nlistener "tcp" {\n'
                       f' address = "127.0.0.1:{port}"\n tls_cert_file = "{cert}"\n tls_key_file = "{key}"\n'
                       '}\n',encoding="utf-8")
        cfg.chmod(0o600)
        env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"HOME":tmp,"BAO_ADDR":base}
        ctx=ssl.create_default_context(cafile=str(cert))
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        opener=build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ctx))

        def api(path, method="GET", data=None, credential=None):
            headers={"Content-Type":"application/json"}
            if credential is not None:
                headers["X-Vault-Token"]=credential
            request=Request(base+"/v1/"+path,method=method,headers=headers,
                            data=json.dumps(data).encode() if data is not None else None)
            with opener.open(request,timeout=4) as response:
                raw=response.read(1_000_001)
                verify(len(raw)<=1_000_000,"API response bound")
                return json.loads(raw) if raw else {}

        process=subprocess.Popen([bao,"server","-config",str(cfg)],env=env,cwd=tmp,
                                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(60):
                verify(process.poll() is None,"OpenBao startup")
                try:
                    api("sys/init")
                    break
                except (URLError,TimeoutError):
                    time.sleep(.25)
            else:
                raise GateError("OpenBao did not become ready")
            init=api("sys/init","PUT",{"secret_shares":1,"secret_threshold":1})
            administrator=init["root_token"]
            api("sys/unseal","PUT",{"key":init["keys_base64"][0]})
            del init
            api("sys/policies/acl/agentic-read","PUT",{"policy":'path "identity/entity/id/placeholder" { capabilities = ["read"] }'},administrator)
            first=api("identity/entity","POST",{"name":"agentic-lab","policies":["agentic-read"]},administrator)["data"]["id"]
            second=api("identity/entity","POST",{"name":"other-lab"},administrator)["data"]["id"]
            api("sys/policies/acl/agentic-read","PUT",
                {"policy":'path "identity/entity/id/'+first+'" { capabilities = ["read"] }'},administrator)
            issued=api("auth/token/create","POST",{"policies":["agentic-read"],"ttl":"5m",
                       "no_default_policy":True,"renewable":False},administrator)["auth"]
            scoped=issued["client_token"]
            check("short_lived_credential",0<issued["lease_duration"]<=300)
            transport=functools.partial(https_json,ca_file=str(cert))
            observed=vault_entity(base,first,scoped,transport)
            check("live_metadata",observed["id"]==first and observed["disabled"] is False and
                  observed["policy_names"]==["agentic-read"])
            try:
                vault_entity(base,second,scoped,transport)
            except GateError:
                check("least_privilege",True)
            else:
                raise GateError("Unexpected second entity access")
            try:
                vault_entity(base,first,scoped)
            except GateError:
                check("untrusted_ca_denied",True)
            else:
                raise GateError("Untrusted CA accepted")

            if spire_server or spire_agent or keycloak:
                verify(all((spire_server,spire_agent,keycloak)), "All federation tools required")
                from federation import spire_lab,keycloak_lab
                from enterprise_lab import setup
                with setup(root,opa,base,cert,key,check) as distributed:
                    spire_lab(root,spire_server,spire_agent,api,administrator,base,cert,key,first,second,check,distributed)
                    keycloak_lab(root,keycloak,api,administrator,base,cert,key,first,second,check,distributed)

            inventory=read_json(ROOT/"labs/inventory.json")
            registry=read_json(ROOT/"labs/registry.json")
            report=assess(inventory,registry)
            policy=ROOT/"integrations/community/assurance.rego"
            data={"governance":report,"identity":observed}
            check("opa_allow",opa_decision(opa,policy,data) is True)
            bad=copy.deepcopy(data);bad["governance"]["counts"]["HIGH"]=1
            check("opa_high_risk_deny",opa_decision(opa,policy,bad) is False)
            bad=copy.deepcopy(data);bad["identity"]["disabled"]=True
            check("opa_disabled_identity_deny",opa_decision(opa,policy,bad) is False)
            bad=copy.deepcopy(data);bad["identity"]["policy_names"].append("unapproved")
            check("opa_excess_policy_deny",opa_decision(opa,policy,bad) is False)
            check("opa_missing_input_deny",opa_decision(opa,policy,{}) is False)
            bom=root/"bom.json"
            bom.write_text(json.dumps(cyclone_inventory(inventory,registry)),encoding="utf-8")
            run_cli([cdx,"validate","--input-file",str(bom),"--input-format","json",
                     "--input-version","v1_6","--fail-on-errors"])
            check("cyclonedx_1_6_schema",True)
            bom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","version":0,"components":[{"type":"invalid"}]}',encoding="utf-8")
            bad=subprocess.run([cdx,"validate","--input-file",str(bom),"--input-format","json",
                                "--input-version","v1_6","--fail-on-errors"],capture_output=True,timeout=30)
            check("cyclonedx_invalid_denied",bad.returncode!=0)
            api("auth/token/revoke","POST",{"token":scoped},administrator)
            try:
                vault_entity(base,first,scoped,transport)
            except GateError:
                check("revoked_credential_denied",True)
            else:
                raise GateError("Revoked credential accepted")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    return {"status":"PASSED","scope":"live disposable OpenBao TLS, OPA CLI, CycloneDX CLI",
            "checks":cases,"total":len(cases)}


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("bao","opa","cdx"):
        p.add_argument("--"+name,required=True)
    for name in ("spire-server","spire-agent","keycloak"):
        p.add_argument("--"+name)
    args=p.parse_args()
    try:
        print(json.dumps(run(args.bao,args.opa,args.cdx,args.spire_server,args.spire_agent,args.keycloak),indent=2))
    except Exception as exc:
        # No API response bodies, credentials or subprocess output in public logs.
        print("Community acceptance failed: "+(str(exc) if isinstance(exc,GateError) else type(exc).__name__ + (f" HTTP {exc.code}" if isinstance(exc,HTTPError) else "")),file=sys.stderr)
        raise SystemExit(1)
