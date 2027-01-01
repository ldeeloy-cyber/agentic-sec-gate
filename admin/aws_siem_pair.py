"""Bounded two-host Wazuh pilot using exact published source files and per-host keys."""
import re
from admin.aws_compute_preflight import require
from admin.aws_pg_pair import public_ca, receive, address
from pathlib import Path

SOURCE="6f8923542d180be952f8da20011c926082b84f07"
FILES={
    'gate_core.py': 'e40ef7e2427e19224999e6cffdb598f5746ac8064dd6967ab0791e4336f3f442',
    'governance.py': '6e5775e66d995f358a0d5a9cb9a55230b68a13e89fc8971dc9c12c356f23b608',
    'llm_controls.py': '51fc95360890048b2066c512a3dd10f41b378b8519e3d6d7ea5ed3d82602df99',
    'providers.py': '93ab98e077ebb9bb3594612860f54673e9de19833df8c9a86efef34da89e03d2',
    'runtime_service.py': '081b8777b264a3dcd47f8e47012d1f51778d37e014ef2f5570e293b17bbc3274',
    'runtime_guard.py': '00b054a0d325bbcf6ad7a44b8ea60515d18adbbca57329022fde86066e46df95',
    'siem_events.py': '4d398f661d888be35366735032264e673912b4efff21598bb93f95d6a8db026a',
    'audit_export.py': '7728f84116534e2e94b3b55687f4950ecb8dfcebeb8bc72c18fba2c4731a5bb2',
    'integrations/wazuh/delivery.py': '2e38105a0781a792ce119ab9b19405fd223c641f8493d15922b115e7dd52fb22',
    'integrations/wazuh/indexer_delivery.py': 'ec81c02cfd5ecc9fdc06b58596b37d410e477d9ab40827504cf55d4713734522',
    'integrations/wazuh/indexer_lab.py': '7773deb0483319e8cdd41b63ced514534127092ca358df8f1311eb2c3cb291f3',
    'integrations/wazuh/remote_ingest.py': 'dfdcc0e2f05c34f8197609b50ed4843c25bd1432f2e15f7765d9a018703c9926',
    'integrations/wazuh/remote_lab.py': '1bc6a4abc0982b886cadcfe93dc07eff67d7f1fcb721f0047bc88d36d1631765',
    'integrations/wazuh/relay.py': '3291168bd12d3c18d5830cb8631191d9867c9027fb8daddae673fe5722bb1d4e',
    'integrations/wazuh/lab.py': '0457cb2bd00a442182764ac7775f9669b93f47c6c76eeb629365e02b81181598',
    'integrations/wazuh/rules.xml': '5b3cf1e3e7e8b3e67ac8229a31e0a67c057c640506a8bfedc1f207595da48a08',
}


def prepare(ip,server):
    ip=address(ip)
    role='indexer' if server else 'manager'
    usage='serverAuth' if server else 'clientAuth'
    downloads='\n'.join(
        f"curl -q -fsS --max-time 18 --retry 2 https://raw.githubusercontent.com/ldeeloy-cyber/agentic-sec-gate/{SOURCE}/{f} -o {f}\n"
        f"echo '{digest}  {f}' | sha256sum --check --status"
        for f,digest in FILES.items())
    transport=Path('integrations/wazuh/pair_transport.py').read_text()
    require('\nEND_TRANSPORT\n' not in transport,'invalid transport')
    return f"""set -eu
umask 077
export HOME=/root
test "$(nproc)" -ge 2
test "$(awk '/^MemTotal:/ {{print $2}}' /proc/meminfo)" -ge 7000000
test "$(df -Pk / | awk 'NR==2 {{print $4}}')" -ge 24000000
mkdir -m 700 /var/lib/agentic-siem
cd /var/lib/agentic-siem
mkdir -p integrations/wazuh tls
dnf -y install docker openssl python3.11 >/dev/null
systemctl start docker
{downloads}
cat > integrations/wazuh/pair_transport.py <<'END_TRANSPORT'
{transport}
END_TRANSPORT
cd tls
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=pilot-{role} -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.crt 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN={role} -keyout node.key -out node.csr 2>/dev/null
printf '%s\\n' 'basicConstraints=critical,CA:FALSE' 'extendedKeyUsage={usage}' 'subjectAltName=IP:{ip}' > ext
openssl x509 -req -in node.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out node.crt 2>/dev/null
rm ca.key
printf 'PUBLIC_CA='
base64 -w0 ca.crt
echo
"""


def stage(server,client,ca,receiver):
    server,client=address(server),address(client)
    require(server!=client and re.fullmatch('[A-Za-z0-9+/=]{200,4096}',ca),'peer input')
    base=f"""set -eu
cd /var/lib/agentic-siem
export HOME=/root
echo '{ca}' | base64 -d > tls/peer.crt
openssl x509 -in tls/peer.crt -noout -checkend 900 >/dev/null
"""
    if receiver:
        return base+f"""sysctl -w vm.max_map_count=262144 >/dev/null
digest=$(python3.11 -m integrations.wazuh.pair_transport indexer {server} {client})
test "$digest" = "$(sha256sum pilot-alerts.json | cut -d' ' -f1)"
PILOT_ALERTS_SHA256="$digest" python3.11 integrations/wazuh/indexer_lab.py > indexer.json 2>indexer.err
python3.11 -c 'import json; d=json.load(open("indexer.json")); assert d["status"]=="PASSED" and all(k in d["checks"] for k in ("offline_batch_preserved","pre_outage_alert_survived","indexer_stop_restart_replay")) and any(k.startswith("manager_alerts_readback_replay_and_isolation_") for k in d["checks"])'
echo INDEXER_OK=$digest
"""
    return base+f"""EXPORT_SYNTHETIC_ALERTS=1 python3.11 integrations/wazuh/lab.py > manager.json 2>manager.err
digest=$(python3.11 -m integrations.wazuh.pair_transport manager {server} {client})
test "$digest" = "$(sha256sum pilot-alerts.json | cut -d' ' -f1)"
echo MANAGER_OK=$digest
"""


def dispatch(call,node,script,timeout):
    require(len(script.encode())<20000,'oversized SSM payload')
    return call('ssm','send-command',{'InstanceIds':[node], 'DocumentName':'AWS-RunShellScript',
        'Parameters':{'commands':[script],'executionTimeout':[str(timeout)]},
        'TimeoutSeconds':120})['Command']['CommandId']


def exercise(call,until,hosts,rule):
    nodes={dict((t['Key'],t['Value']) for t in h['Tags'])['AgenticSecGateRole']:h for h in hosts}
    a,b=nodes['siem-manager'],nodes['siem-indexer']
    m,i=a['InstanceId'],b['InstanceId']
    client,server=address(a['PrivateIpAddress']),address(b['PrivateIpAddress'])
    require(m!=i and server!=client and rule['IpPermissions']==[{'IpProtocol':'tcp','FromPort':9200,
            'ToPort':9200,'IpRanges':[{'CidrIp':client+'/32'}]}],'unexpected SIEM binding')
    one=dispatch(call,m,prepare(client,False),240)
    two=dispatch(call,i,prepare(server,True),240)
    ca1=public_ca(receive(call,until,m,one,'manager staging'))
    ca2=public_ca(receive(call,until,i,two,'indexer staging'))
    require(ca1!=ca2,'duplicate trust')
    def permitted():
        groups=call('ec2','describe-security-groups',{'GroupIds':[rule['GroupId']]})['SecurityGroups']
        require(len(groups)==1 and groups[0]['GroupId']==rule['GroupId'],'wrong group')
        entries=groups[0]['IpPermissions']
        if not entries:
            return False
        x=entries[0]
        require(len(entries)==1 and x['IpProtocol']=='tcp' and x['FromPort']==x['ToPort']==9200
                and x['IpRanges']==[{'CidrIp':client+'/32'}]
                and not any(x.get(k) for k in ('UserIdGroupPairs','PrefixListIds','Ipv6Ranges')),'unexpected peer')
        return True
    print('SIEM_READY_FOR_PRIVATE_PEER',flush=True)
    until(permitted,'private SIEM peer unavailable',240)
    two=dispatch(call,i,stage(server,client,ca1,True),540)
    one=dispatch(call,m,stage(server,client,ca2,False),360)
    def wait(fn,label,_):
        until(fn,label,375)
    out=receive(call,wait,m,one,'manager delivery')
    match=re.search(r'^MANAGER_OK=([a-f0-9]{64})$',out,re.M)
    require(match is not None,'manager digest')
    out=receive(call,wait,i,two,'indexer readback')
    require('INDEXER_OK='+match[1] in out.splitlines(),'delivery mismatch')
    print('TWO_HOST_WAZUH_MTLS_LOST_ACK_INDEXER_OUTAGE_RESTART_REPLAY_READBACK_ISOLATION_VERIFIED')


if __name__=='__main__':
    # Verify every external source pin on a runner without AWS credentials.
    import hashlib
    import subprocess
    for path,expected in FILES.items():
        require(hashlib.sha256(Path(path).read_bytes()).hexdigest()==expected,'source drift')
        url=f'https://raw.githubusercontent.com/ldeeloy-cyber/agentic-sec-gate/{SOURCE}/{path}'
        data=subprocess.check_output(['curl','-q','-fsS','--retry','2','--max-time','18',url],timeout=65)
        require(hashlib.sha256(data).hexdigest()==expected,'published file mismatch')
    print('VERIFIED_PUBLISHED_SIEM_INPUTS',len(FILES))
