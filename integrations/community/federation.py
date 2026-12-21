"""Disposable SPIRE and Keycloak acceptance against a real JWT-capable vault.

No credentials are printed. Only loopback listeners; never use these lab
configurations in production. The two issuers are independent trust domains.
"""
import contextlib
import functools
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import threading
import time
from urllib.parse import urlencode
from urllib.request import Request,build_opener,HTTPSHandler,ProxyHandler
from urllib.error import HTTPError,URLError

from gate_core import GateError
from providers import NoRedirect,https_json,vault_entity


def need(condition,label):
    if not condition:
        raise GateError("Federation acceptance: "+label)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]


def cli(args, **kw):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=20,**kw)
    if p.returncode:
        raise GateError("SPIRE CLI failed: "+str(args[1]))
    return p.stdout


@contextlib.contextmanager
def process(args, cwd, env=None):
    p=subprocess.Popen([str(x) for x in args],cwd=cwd,env=env,stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL,start_new_session=True)
    try:
        yield p
    finally:
        import signal
        try:
            os.killpg(p.pid,signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL)
            p.wait(timeout=5)


def wait(p, check, label, attempts=120):
    for _ in range(attempts):
        need(p.poll() is None,label+" exited")
        try:
            result=check()
            if result:
                return result
        except (GateError,URLError,OSError,ValueError,subprocess.TimeoutExpired):
            pass
        time.sleep(.5)
    raise GateError(label+" timeout")


def configure_role(api, admin, mount, config, claims, first):
    api("sys/auth/"+mount,"POST",{"type":"jwt"},admin)
    api("auth/"+mount+"/config","POST",config,admin)
    api("auth/"+mount+"/role/workload","POST",{
        "role_type":"jwt","user_claim":"sub","bound_audiences":["agentic-vault"],
        "token_policies":["agentic-read"],"token_ttl":"60s","token_explicit_max_ttl":"60s",
        "token_no_default_policy":True,**claims},admin)


def runtime_role(api,admin,mount,claims):
    api("sys/policies/acl/agentic-runtime","PUT",{"policy":'path "auth/token/revoke-self" { capabilities = ["update"] }'},admin)
    api("auth/"+mount+"/role/runtime","POST",{
        "role_type":"jwt","user_claim":"sub","bound_audiences":["agentic-runtime"],
        "token_policies":["agentic-runtime"],"token_ttl":"60s","token_explicit_max_ttl":"60s",
        "token_no_default_policy":True,**claims},admin)


def acceptance(api,admin,mount,jwt,wrong_jwt,base,ca,first,second,check):
    def login(value):
        return api("auth/"+mount+"/login","POST",{"role":"workload","jwt":value})["auth"]
    for label,value in (("wrong_claim",wrong_jwt),("tampered_signature",jwt.rsplit(".",1)[0]+".AAAA")):
        try:
            login(value)
        except HTTPError as exc:
            need(exc.code in (400,403),"unexpected rejection status")
            check(mount+"_"+label+"_denied",True)
        else:
            raise GateError(mount+" invalid JWT accepted")
    auth=login(jwt)
    token=auth["client_token"]
    check(mount+"_short_lived",0<auth["lease_duration"]<=60 and auth["policies"]==["agentic-read"])
    transport=functools.partial(https_json,ca_file=str(ca))
    check(mount+"_metadata",vault_entity(base,first,token,transport)["id"]==first)
    try:
        vault_entity(base,second,token,transport)
    except GateError:
        check(mount+"_cross_identity_denied",True)
    else:
        raise GateError("unexpected identity access")
    api("auth/token/revoke","POST",{"token":token},admin)
    try:
        vault_entity(base,first,token,transport)
    except GateError:
        check(mount+"_revoked_denied",True)
    else:
        raise GateError("revoked vault token accepted")


@contextlib.contextmanager
def jwks_endpoint(keys, cert, key):
    payload=json.dumps({"keys":keys}).encode()
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            if self.path!="/jwks":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
    with http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler) as srv:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert,key)
        srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
        t=threading.Thread(target=srv.serve_forever,daemon=True)
        t.start()
        try:
            yield "https://127.0.0.1:"+str(srv.server_port)+"/jwks"
        finally:
            srv.shutdown()
            t.join(5)


def spire_lab(root,server,agent,api,admin,base,cert,key,first,second,check,distributed=None):
    # Short Unix socket paths, inside the private temporary lab directory.
    path=root/"spire"
    path.mkdir(mode=0o700)
    sd=path/"s"; ad=path/"a"; sd.mkdir(); ad.mkdir()
    ss=path/"s.sock"; ws=path/"w.sock"
    sc=path/"server.conf"; ac=path/"agent.conf"
    p=port()
    sc.write_text(f'''server {{
 bind_address = "127.0.0.1"
 bind_port = "{p}"
 socket_path = "{ss}"
 trust_domain = "agentic.test"
 data_dir = "{sd}"
 log_level = "ERROR"
}}
plugins {{
 DataStore "sql" {{ plugin_data {{ database_type = "sqlite3" connection_string = "{sd}/db" }} }}
 NodeAttestor "join_token" {{ plugin_data {{}} }}
 KeyManager "memory" {{ plugin_data {{}} }}
}}
''')
    def server_cli(*args):
        return cli([server,*args,"-socketPath",ss],cwd=path)
    with process([server,"run","-config",sc],path) as srv:
        wait(srv,lambda:server_cli("healthcheck"),"SPIRE server",40)
        node="spiffe://agentic.test/node"
        allowed="spiffe://agentic.test/workload/finance"
        token=server_cli("token","generate","-spiffeID",node).strip().split()[-1]
        bundle=path/"root.pem"
        bundle.write_text(server_cli("bundle","show"))
        join=path/"join"; join.write_text(token); join.chmod(0o600)
        ac.write_text(f'''agent {{
 data_dir = "{ad}"
 server_address = "127.0.0.1"
 server_port = "{p}"
 socket_path = "{ws}"
 trust_bundle_path = "{bundle}"
 trust_domain = "agentic.test"
 join_token_file = "{join}"
 log_level = "ERROR"
}}
plugins {{
 NodeAttestor "join_token" {{ plugin_data {{}} }}
 KeyManager "disk" {{ plugin_data {{ directory = "{ad}" }} }}
 WorkloadAttestor "unix" {{ plugin_data {{}} }}
}}
''')
        with process([agent,"run","-config",ac],path) as ag:
            wait(ag,lambda:cli([agent,"healthcheck","-socketPath",ws],cwd=path),"SPIRE agent",60)
            server_cli("entry","create","-parentID",node,"-spiffeID",allowed,
                       "-selector","unix:uid:"+str(os.getuid()),"-jwtSVIDTTL","120")
            def fetch(audience,identity=allowed):
                raw=cli([agent,"api","fetch","jwt","-socketPath",ws,"-audience",audience,
                         "-spiffeID",identity,"-output","json"],cwd=path)
                return json.loads(raw)[0]["svids"][0]["svid"]
            jwt=wait(ag,lambda:fetch("agentic-vault"),"SPIRE workload registration",120)
            wrong=fetch("other-service")
            check("spire_workload_attested",True)
            try:
                fetch("agentic-vault","spiffe://agentic.test/workload/unregistered")
            except GateError:
                check("spire_unregistered_identity_denied",True)
            else:
                raise GateError("unregistered SPIFFE identity accepted")
            jwks=json.loads(server_cli("bundle","show","-format","spiffe"))
            keys=[{**k,"use":"sig"} for k in jwks["keys"] if k.get("use")=="jwt-svid"]
            need(bool(keys),"SPIRE JWT trust keys missing")
            with jwks_endpoint(keys,cert,key) as endpoint:
                configure_role(api,admin,"spire",{"jwks_url":endpoint,"jwks_ca_pem":cert.read_text()},
                               {"bound_subject":allowed},first)
                acceptance(api,admin,"spire",jwt,wrong,base,cert,first,second,check)
                if distributed:
                    runtime_role(api,admin,"spire",{"bound_subject":allowed})
                    distributed("spire",fetch("agentic-runtime"),jwt)


def keycloak_lab(root,kc,api,admin,base,cert,key,first,second,check,distributed=None):
    path=root/"keycloak"
    path.mkdir(mode=0o700)
    # The extracted distribution belongs to this disposable CI job.
    kc=Path(kc).resolve()
    import_dir=kc.parent.parent/"data"/"import"
    import_dir.mkdir(parents=True,exist_ok=True)
    # The existing import is a disposable synthetic realm; never let other
    # local users read it or follow a preexisting realm file.
    import_dir.chmod(0o700)
    client_a=secrets.token_urlsafe(32); client_b=secrets.token_urlsafe(32); runtime_key=secrets.token_urlsafe(32)
    dashboard_a=secrets.token_urlsafe(32); dashboard_b=secrets.token_urlsafe(32); introspection_key=secrets.token_urlsafe(32)
    def client(name,credential,audience):
        return {"clientId":name,"enabled":True,"protocol":"openid-connect",
                "publicClient":False,"secret":credential,"serviceAccountsEnabled":True,
                "standardFlowEnabled":False,"directAccessGrantsEnabled":False,
                "protocolMappers":[{"name":"vault-audience","protocol":"openid-connect",
                  "protocolMapper":"oidc-audience-mapper","config":{"included.custom.audience":audience,
                   "access.token.claim":"true","id.token.claim":"false","introspection.token.claim":"true"}}]}
    realm=import_dir/"agentic-realm.json"
    fd=os.open(realm,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as file:
        json.dump({"realm":"agentic","enabled":True,"sslRequired":"all",
        "accessTokenLifespan":120,"clients":[client("finance",client_a,"agentic-vault"),
                                           client("other",client_b,"agentic-vault"),client("finance-runtime",runtime_key,"agentic-runtime"),
                                           client("dashboard-finance",dashboard_a,"agentic-dashboard"),
                                           client("dashboard-other",dashboard_b,"agentic-dashboard"),
                                           client("agentic-dashboard",introspection_key,"agentic-dashboard")]},file)
    p=port()
    issuer=f"https://127.0.0.1:{p}/realms/agentic"
    ctx=ssl.create_default_context(cafile=str(cert))
    opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ctx))
    def request(url,data=None):
        req=Request(url,data=urlencode(data).encode() if data is not None else None,
                    headers={"Content-Type":"application/x-www-form-urlencoded"})
        with opener.open(req,timeout=8) as response:
            raw=response.read(1_000_001)
            need(len(raw)<=1_000_000,"Keycloak response too large")
            return json.loads(raw)
    env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"HOME":str(path)}
    if os.environ.get("JAVA_HOME_21_X64"):
        env["JAVA_HOME"]=os.environ["JAVA_HOME_21_X64"]
    elif os.environ.get("JAVA_HOME"):
        env["JAVA_HOME"]=os.environ["JAVA_HOME"]
    try:
        with process([kc,"start-dev","--import-realm","--http-enabled=false","--http-host=127.0.0.1",
                      "--https-port="+str(p),"--hostname="+issuer.rsplit("/realms/",1)[0],
                      "--https-certificate-file="+str(cert),"--https-certificate-key-file="+str(key)],path,env) as proc:
            discovery=wait(proc,lambda:request(issuer+"/.well-known/openid-configuration"),"Keycloak",240)
            need(discovery["issuer"]==issuer and discovery["jwks_uri"]==issuer+"/protocol/openid-connect/certs",
                 "Keycloak discovery mismatch")
            def login(name,credential):
                return request(issuer+"/protocol/openid-connect/token",{"grant_type":"client_credentials",
                               "client_id":name,"client_secret":credential})["access_token"]
            jwt=login("finance",client_a)
            wrong=login("other",client_b)
            check("keycloak_service_account_oidc",True)
            configure_role(api,admin,"keycloak",{"jwks_url":discovery["jwks_uri"],
                            "jwks_ca_pem":cert.read_text(),"bound_issuer":issuer,
                            "jwt_supported_algs":["RS256"]},{"bound_claims":{"azp":"finance"}},first)
            acceptance(api,admin,"keycloak",jwt,wrong,base,cert,first,second,check)
            if distributed:
                runtime_role(api,admin,"keycloak",{"bound_claims":{"azp":"finance-runtime"}})
                distributed("keycloak",login("finance-runtime",runtime_key),jwt)
            # Separate audience and confidential introspection client. Each
            # credential and token exists only in this disposable lab.
            from dashboard_idp_lab import acceptance as dashboard_acceptance
            after_shutdown=dashboard_acceptance(path,issuer,cert,introspection_key,
                login("dashboard-finance",dashboard_a),login("dashboard-other",dashboard_b),jwt,check)
        after_shutdown()
    finally:
        realm.unlink(missing_ok=True)
