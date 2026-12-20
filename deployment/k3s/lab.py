"""Disposable single-node K3s lab: restricted pods, actual runtime, default-deny
network policy and per-replica PVC recovery. NOT distributed-runtime HA.
Run only on a fresh GitHub-hosted Linux VM; never on an existing cluster.
"""
import argparse
import hashlib
import json
import os
import re
import signal
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
HERE=Path(__file__).resolve().parent
K3S_URL="https://github.com/k3s-io/k3s/releases/download/v1.34.12%2Bk3s1/k3s"
K3S_SHA="ef1df26b26276c0f6d962391c94e12f9362d1f1e30ec7a7926e9ddb84b0d66ce"
BASE="python@sha256:a36c24f9cbdf4fd0f52d67f0823eeac19c2028c637cecc392d97f980d4fec56b"


def command(args,timeout=60,check=True,**kw):
    p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=timeout,**kw)
    if check and p.returncode:
        raise RuntimeError(" ".join(str(x) for x in args[:6])+" failed: "+(p.stdout+"\n"+p.stderr)[-1000:])
    return p


STORAGE_CLASS="agentic-lab-static"
NODE="agentic-lab-node"


def storage_objects(root):
    """Pre-bind distinct local disks to the two exact StatefulSet claims.
    
    Only the disposable VM's root operator calls this; no privileged pod or
    dynamic provisioner is needed. Retain prevents a claim deletion wiping state.
    """
    root=Path(root)
    if not root.is_absolute() or root.resolve()!=root:
        raise RuntimeError("Untrusted volume root")
    items=[{"apiVersion":"storage.k8s.io/v1","kind":"StorageClass",
            "metadata":{"name":STORAGE_CLASS},"provisioner":"kubernetes.io/no-provisioner",
            "volumeBindingMode":"WaitForFirstConsumer","reclaimPolicy":"Retain"}]
    for i in range(2):
        items.append({"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":f"agentic-local-{i}"},
            "spec":{"capacity":{"storage":"64Mi"},"volumeMode":"Filesystem","accessModes":["ReadWriteOnce"],
                    "persistentVolumeReclaimPolicy":"Retain","storageClassName":STORAGE_CLASS,
                    "claimRef":{"namespace":"agentic-lab","name":f"data-runtime-{i}"},
                    "local":{"path":str(root/f"replica-{i}")},
                    "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[
                        {"key":"kubernetes.io/hostname","operator":"In","values":[NODE]}]}]}}}})
    return {"apiVersion":"v1","kind":"List","items":items}


def claim_bindings(claims):
    """Reject swapped, missing, duplicate or unbound claims."""
    expected={f"data-runtime-{i}":f"agentic-local-{i}" for i in range(2)}
    rows=claims.get("items",[])
    if len(rows)!=2:
        raise RuntimeError("Unexpected PVC count")
    actual={}
    for row in rows:
        name=row["metadata"]["name"]
        spec=row["spec"]
        if name in actual or row["status"]["phase"]!="Bound" or spec["storageClassName"]!=STORAGE_CLASS:
            raise RuntimeError("Unexpected PVC binding")
        actual[name]=spec["volumeName"]
    if actual!=expected:
        raise RuntimeError("Unexpected PVC identity")
    return actual


# A probe launch failure is never a network denial. Only explicit outcomes
# printed inside the trusted lab container count. TCP refusal is an explicit
# connection failure, but is accepted post-policy only with verified live target.
PROBE_CODE="""import errno,socket,sys
try:
    socket.create_connection((sys.argv[1],8080),timeout=2).close()
except TimeoutError:
    print("AGENTIC_PROBE_BLOCKED")
except OSError as exc:
    if exc.errno not in (errno.ETIMEDOUT,errno.EHOSTUNREACH,errno.ENETUNREACH,errno.EACCES,errno.EPERM,errno.ECONNREFUSED):
        raise
    print("AGENTIC_PROBE_BLOCKED")
else:
    print("AGENTIC_PROBE_CONNECTED")
"""


def network_probe(execute, ip):
    result=execute("exec","runtime-0","-c","agent","--","python","-c",PROBE_CODE,ip,
                   check=False,timeout=10)
    outcome=result.stdout.strip()
    if result.returncode!=0 or outcome not in ("AGENTIC_PROBE_CONNECTED","AGENTIC_PROBE_BLOCKED"):
        raise RuntimeError("Network probe launch or outcome inconclusive")
    return outcome=="AGENTIC_PROBE_CONNECTED"


def shutdown_lab(binary,kubeconfig,proc,log):
    try:
        if kubeconfig.exists():
            try:
                command([binary,"kubectl","--kubeconfig",kubeconfig,"delete","namespace","agentic-lab","--wait=false"],
                        check=False,timeout=30)
            except (OSError,subprocess.TimeoutExpired):
                print("K3s namespace cleanup incomplete",file=sys.stderr)
    finally:
        try:
            try: os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError: pass
            try: proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                try: os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                proc.wait(timeout=10)
        finally:
            log.close()


def gateway_status(pod):
    rows=[c for c in pod["status"]["containerStatuses"] if c["name"]=="gateway"]
    if len(rows)!=1:
        raise RuntimeError("Missing gateway status")
    row=rows[0]
    cid=row["containerID"]
    if not re.fullmatch(r"containerd://[a-f0-9]{64}",cid) or type(row["restartCount"]) is not int:
        raise RuntimeError("Unexpected gateway container status")
    return pod["metadata"]["uid"],cid.split("://",1)[1],row["restartCount"],row.get("ready") is True


def stop_gateway_container(binary,work,container_id):
    """Use the fresh K3s VM's actual CRI endpoint, not install-script config."""
    if not re.fullmatch(r"[a-f0-9]{64}",container_id):
        raise RuntimeError("Unexpected gateway container ID")
    # The standalone binary with a custom --data-dir does not install the
    # default crictl.yaml. JSON is valid YAML; the explicit config is local
    # to our private disposable working directory. Bound the RPC separately
    # from the intentional zero-second container stop grace period; the
    # default short client RPC can expire under runner/containerd load.
    endpoint="unix:///run/k3s/containerd/containerd.sock"
    config=work/"crictl.json"
    with config.open("x") as f:
        json.dump({"runtime-endpoint":endpoint,"image-endpoint":endpoint,"timeout":20},f)
    config.chmod(0o600)
    command([binary,"crictl","--config",config,"stop","--timeout","0",container_id],timeout=35)


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--disposable-host",action="store_true",required=True)
    p.parse_args()
    if os.geteuid()!=0 or any(Path(x).exists() for x in ("/run/k3s","/etc/rancher/k3s","/var/lib/rancher/k3s")):
        raise RuntimeError("Fresh dedicated root VM required")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",6443))
    checks=[]
    def need(name,ok):
        if not ok: raise RuntimeError(name)
        checks.append(name)
    with tempfile.TemporaryDirectory(prefix="agentic-k3s-") as tmp:
        work=Path(tmp);binary=work/"k3s";kubeconfig=work/"kubeconfig"
        command(["curl","--fail","--silent","--show-error","--location","--proto","=https","--proto-redir","=https",
                 "--max-time","180","-o",binary,K3S_URL],timeout=190)
        with binary.open("rb") as f:
            digest=hashlib.file_digest(f,"sha256").hexdigest()
        need("k3s_binary_checksum",digest==K3S_SHA);binary.chmod(0o755)
        command(["docker","pull","--platform","linux/amd64",BASE],timeout=180)
        # Small context, no unrelated files or credentials; build cannot access network.
        build=work/"build";build.mkdir()
        for name in ("runtime_service.py","runtime_client.py","runtime_guard.py","gate_core.py","governance.py","llm_controls.py"):
            shutil.copyfile(ROOT/name,build/name)
        (build/"deployment/k3s").mkdir(parents=True)
        shutil.copyfile(HERE/"policy.json",build/"deployment/k3s/policy.json")
        shutil.copyfile(HERE/"Dockerfile",build/"Dockerfile")
        command(["docker","build","--network","none","--pull=false","--platform","linux/amd64","-t","agentic-k3s-reference:lab",build],timeout=120)
        archive=work/"image.tar"
        command(["docker","save","-o",archive,"agentic-k3s-reference:lab"],timeout=60)
        log=(work/"server.log").open("w+")
        proc=subprocess.Popen([str(binary),"server","--data-dir",str(work/"data"),
                               "--write-kubeconfig",str(kubeconfig),"--write-kubeconfig-mode","0600",
                               "--bind-address","127.0.0.1","--disable=traefik,servicelb,metrics-server,local-storage",
                               "--node-name","agentic-lab-node"],stdout=log,stderr=log,start_new_session=True)
        try:
            def kub(*args,**kw):
                return command([binary,"kubectl","--kubeconfig",kubeconfig,*args],**kw)
            for _ in range(120):
                if proc.poll() is not None: raise RuntimeError("K3s exited")
                if kubeconfig.exists() and kub("get","node","agentic-lab-node",check=False,timeout=8).returncode==0: break
                time.sleep(1)
            else: raise RuntimeError("K3s node registration timeout")
            kub("wait","--for=condition=Ready","node/agentic-lab-node","--timeout=180s",timeout=190)
            need("real_k3s_node_ready",True)
            # Pre-create static local disks rather than depending on a crashing
            # external dynamic provisioner on the hosted runner. The mount root
            # matches fsGroup and setgid so kubelet does not recursively relax
            # the private journal permissions after pod recreation.
            storage=work/"volumes";storage.mkdir(mode=0o700)
            for i in range(2):
                disk=storage/f"replica-{i}"
                disk.mkdir(mode=0o700)
                os.chown(disk,10001,10003)
                disk.chmod(0o2770)
            kub("apply","-f","-",input=json.dumps(storage_objects(storage)))
            need("static_local_volumes_created",True)
            command([binary,"ctr","images","import",archive],timeout=120)
            kub("apply","-f",HERE/"workloads.json")
            n=lambda *args,**kw:kub("-n","agentic-lab",*args,**kw)
            n("rollout","status","statefulset/runtime","--timeout=180s",timeout=190)
            n("wait","--for=condition=Ready","pod/network-probe","--timeout=90s",timeout=100)
            bound=claim_bindings(json.loads(n("get","pvc","-o","json").stdout))
            need("distinct_pvc_bindings",True)
            need("two_replicas_ready",json.loads(n("get","statefulset/runtime","-o","json").stdout)["status"]["readyReplicas"]==2)
            def request(pod,role,value):
                p=n("exec","-i",pod,"-c",role,"--","python","-m","runtime_client","--socket","/ipc/run/gateway.sock",
                    "--server-uid","10001",input=json.dumps(value),check=False,timeout=12)
                if p.returncode not in (0,1): raise RuntimeError("Runtime client error")
                return json.loads(p.stdout)["status"]
            balance={"op":"invoke","tool":"balance","args":{"account":"alpha"}}
            need("both_real_gateways_authorize",all(request("runtime-"+str(i),"agent",balance)=="ALLOW" for i in (0,1)))
            need("cross_tenant_denied",request("runtime-0","agent",{"op":"invoke","tool":"balance","args":{"account":"beta"}})=="DENY")
            probe="import os; from pathlib import Path; assert os.getuid()==10002; assert not Path('/data/state').exists(); assert not Path('/var/run/secrets/kubernetes.io/serviceaccount/token').exists(); s=Path('/proc/self/status').read_text(); assert 'NoNewPrivs:\\t1' in s; assert any(x.startswith('CapEff:') and int(x.split()[1],16)==0 for x in s.splitlines()); assert not os.access('/app/policy.json',os.W_OK)"
            n("exec","runtime-0","-c","agent","--","python","-c",probe)
            need("restricted_agent_identity_and_filesystem",True)
            privileged={"apiVersion":"v1","kind":"Pod","metadata":{"name":"forbidden","namespace":"agentic-lab"},
                        "spec":{"serviceAccountName":"runtime-unprivileged","containers":[{"name":"test","image":"agentic-k3s-reference:lab","securityContext":{"privileged":True}}]}}
            denied=n("apply","--dry-run=server","-f","-",input=json.dumps(privileged),check=False)
            need("pod_security_admission_rejects_privileged",denied.returncode!=0 and "violates PodSecurity" in denied.stderr)
            ip=json.loads(n("get","pod/network-probe","-o","json").stdout)["status"]["podIP"]
            def connect(stage):
                try:
                    return network_probe(n,ip)
                except RuntimeError as exc:
                    raise RuntimeError("Network probe inconclusive ("+stage+")") from exc
            def target_live():
                actual=json.loads(n("get","pod/network-probe","-o","json").stdout)
                if actual["status"]["podIP"]!=ip:
                    raise RuntimeError("Network probe target IP changed")
                n("exec","network-probe","--","python","-c",
                  "import socket; socket.create_connection(('127.0.0.1',8080),timeout=2).close()")
            for _ in range(15):
                if connect("pre-policy"): break
                time.sleep(1)
            else: raise RuntimeError("Positive network control did not connect")
            need("pre_policy_network_positive_control",True)
            n("apply","-f",HERE/"network-policy.json")
            for _ in range(20):
                if not connect("post-policy"): break
                time.sleep(1)
            else: raise RuntimeError("Network policy failed")
            # Verify the target remained listening, independent of the denied peer.
            target_live()
            need("default_deny_blocks_peer_network",not connect("post-policy confirmation"))
            target_live()
            need("agent_cannot_stop",request("runtime-0","agent",{"op":"stop"})=="DENY")
            need("authorized_operator_stop",request("runtime-0","operator",{"op":"stop"})=="STOPPED")
            need("stopped_runtime_denies",request("runtime-0","agent",balance)=="DENY")
            # CRI stop from the dedicated host forces a container restart without
            # deleting the Pod/emptyDir. The stop latch and journal must survive.
            def pod_status():
                return json.loads(n("get","pod/runtime-0","-o","json").stdout)
            def state_digest():
                p=n("exec","runtime-0","-c","gateway","--","python","-c",
                    "from pathlib import Path; import hashlib; p=Path('/data/state'); assert (p/'STOPPED').is_file(); print(hashlib.sha256((p/'audit.jsonl').read_bytes()).hexdigest())")
                digest=p.stdout.strip()
                if not re.fullmatch(r"[a-f0-9]{64}",digest):
                    raise RuntimeError("Invalid journal digest")
                return digest
            before=gateway_status(pod_status())
            journal_digest=state_digest()
            stop_gateway_container(binary,work,before[1])
            for _ in range(90):
                try:
                    after=gateway_status(pod_status())
                    if after[0]!=before[0]:
                        raise RuntimeError("Pod changed during container restart")
                    if after[1]!=before[1] and after[2]>before[2] and after[3]:
                        if request("runtime-0","agent",balance)=="DENY":
                            break
                except (KeyError,subprocess.TimeoutExpired):
                    pass
                except RuntimeError as exc:
                    if str(exc)=="Pod changed during container restart":
                        raise
                time.sleep(1)
            else:
                raise RuntimeError("Same-Pod gateway restart did not recover")
            need("same_pod_gateway_restart_and_socket_recovery",after[0]==before[0] and after[1]!=before[1])
            need("same_pod_journal_and_stop_latch_preserved",state_digest()==journal_digest and
                 request("runtime-0","agent",balance)=="DENY")
            old=json.loads(n("get","pod/runtime-0","-o","json").stdout)["metadata"]["uid"]
            n("delete","pod/runtime-0","--wait=true","--timeout=60s",timeout=70)
            n("rollout","status","statefulset/runtime","--timeout=120s",timeout=130)
            n("wait","--for=condition=Ready","pod/runtime-0","--timeout=120s",timeout=130)
            new=json.loads(n("get","pod/runtime-0","-o","json").stdout)["metadata"]["uid"]
            need("pvc_bindings_preserved",claim_bindings(json.loads(n("get","pvc","-o","json").stdout))==bound)
            n("exec","runtime-0","-c","gateway","--","python","-c",
              "from pathlib import Path; import os; p=Path('/data/state'); assert p.stat().st_uid==os.getuid(); assert p.stat().st_mode & 0o077==0; assert (p/'audit.jsonl').stat().st_mode & 0o077==0")
            need("private_journal_modes_preserved",True)
            need("pvc_stop_persists_after_pod_recreation",new!=old and request("runtime-0","agent",balance)=="DENY")
            need("independent_replica_still_available",request("runtime-1","agent",balance)=="ALLOW")
            print(json.dumps({"status":"PASSED","scope":"single-node real K3s local runtime, restricted pods, network policy, per-replica PVC recovery",
                              "checks":checks,"total":len(checks),"limitations":"Static local PVs only; dynamic provisioning, shared authorization state, multi-node failover and federated runtime HA not qualified."},indent=2))
        except Exception:
            # Bounded diagnostics from disposable synthetic infrastructure only.
            if kubeconfig.exists():
                for args in (("get","pods","-A","-o","wide"),("get","pv"),("-n","agentic-lab","get","pvc"),("-n","agentic-lab","get","events","--sort-by=.lastTimestamp"),("-n","agentic-lab","logs","runtime-0","-c","gateway","--tail=25"),("-n","agentic-lab","logs","runtime-0","-c","gateway","--previous","--tail=25")):
                    try:
                        diagnostic=command([binary,"kubectl","--kubeconfig",kubeconfig,*args],check=False,timeout=12)
                        print(("K3s diagnostic "+str(args)+":\n"+diagnostic.stdout+"\n"+diagnostic.stderr)[-4000:],file=sys.stderr)
                    except Exception: pass
            raise
        finally:
            # Preserve the original acceptance error even if cleanup also fails.
            active_error=sys.exc_info()[0] is not None
            try:
                shutdown_lab(binary,kubeconfig,proc,log)
            except Exception:
                print("K3s process cleanup incomplete",file=sys.stderr)
                if not active_error:
                    raise


if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("K3s acceptance failed: "+str(exc)[:1000],file=sys.stderr)
        raise SystemExit(1)
