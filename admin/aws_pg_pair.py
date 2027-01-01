"""Synthetic PostgreSQL physical replication. Private keys stay on each disposable host."""
import base64
import ipaddress
import json
import re
import time

from admin.aws_compute_preflight import require

IMAGE = "postgres@sha256:868b5ee219026c0f34c99d696d4494ccb3705cf1a18bed1e0b9de64d9c011ccd"
PREP = """set -eu
umask 077
export HOME=/root
dnf -y install docker openssl >/dev/null
systemctl start docker
docker pull --platform linux/amd64 IMAGE >/dev/null
""".replace("IMAGE", IMAGE)


def address(value):
    ip = ipaddress.IPv4Address(value)
    require(ip in ipaddress.ip_network("10.177.0.0/25"), "not a lab address")
    return str(ip)


def prepare(ip, server):
    ip = address(ip)
    cn = 'primary' if server else 'agentic_replica'
    usage = 'serverAuth' if server else 'clientAuth'
    return PREP + f"""mkdir -m 700 /var/lib/agentic-pg
cd /var/lib/agentic-pg
mkdir data tls
cd tls
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=pilot-{cn} -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.crt 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN={cn} -keyout node.key -out node.csr 2>/dev/null
printf '%s\\n' 'basicConstraints=critical,CA:FALSE' 'extendedKeyUsage={usage}' 'subjectAltName=IP:{ip}' > ext
openssl x509 -req -in node.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out node.crt 2>/dev/null
rm ca.key
chmod 600 node.key
printf 'PUBLIC_CA='
base64 -w0 ca.crt
echo
"""


def public_ca(output):
    match = re.search(r'^PUBLIC_CA=([A-Za-z0-9+/=]{200,4096})$', output, re.M)
    require(match is not None, 'missing peer CA')
    raw = base64.b64decode(match[1], validate=True)
    require(re.fullmatch(rb'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?', raw),
            'invalid public CA')
    return match[1]


SQL = 'docker exec -u postgres pilot-db psql -X -v ON_ERROR_STOP=1 -Atq -U postgres -d postgres'


def boot(primary, standby, ca, server):
    primary, standby = address(primary), address(standby)
    require(primary != standby and re.fullmatch(r'[A-Za-z0-9+/=]{200,4096}', ca), 'invalid peer')
    common = f"""set -eu
umask 077
cd /var/lib/agentic-pg
echo '{ca}' | base64 -d > tls/peer.crt
openssl x509 -in tls/peer.crt -noout -checkend 900 >/dev/null
owner=$(docker run --rm --network none --entrypoint sh {IMAGE} -c 'echo "$(id -u postgres):$(id -g postgres)"')
chown -R "$owner" data tls
chmod 700 data tls
"""
    opts = '--network host --user postgres --memory 768m --cap-drop ALL --security-opt no-new-privileges -v "$PWD/data:/db:Z" -v "$PWD/tls:/tls:ro,Z"'
    if server:
        common += f"""docker run --rm {opts} --entrypoint initdb {IMAGE} -D /db -U postgres --auth-local=peer --auth-host=reject >/dev/null
printf '%s\\n' 'local all postgres peer' 'hostssl replication agentic_replica {standby}/32 cert' > data/pg_hba.conf
"""
        listen = f"-c listen_addresses={primary} -c ssl=on -c ssl_cert_file=/tls/node.crt -c ssl_key_file=/tls/node.key -c ssl_ca_file=/tls/peer.crt"
    else:
        conn = f'host={primary} user=agentic_replica application_name=pilot sslmode=verify-full sslrootcert=/tls/peer.crt sslcert=/tls/node.crt sslkey=/tls/node.key connect_timeout=8'
        common += f"""docker run --rm {opts} --entrypoint pg_basebackup {IMAGE} -D /db -X stream -R -w -d '{conn}'
"""
        listen = "-c listen_addresses= -c ssl=off"
    common += f"""docker run -d --name pilot-db {opts} --entrypoint postgres {IMAGE} -D /db {listen} >/dev/null
for n in $(seq 1 40); do
  if {SQL} -c 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 1
done
"""
    if server:
        common += f"""{SQL} -c 'CREATE ROLE agentic_replica WITH REPLICATION LOGIN' -c 'CREATE TABLE pilot(id int primary key)'
"""
    else:
        common += f"""test "$({SQL} -c 'SELECT pg_is_in_recovery()')" = t
"""
    return common + 'echo READY\n'


def write_probe():
    return f"""set -eu
test "$({SQL} -c "SELECT count(*) FROM pg_stat_replication r JOIN pg_stat_ssl s USING(pid) WHERE r.application_name='pilot' AND r.state='streaming' AND s.ssl AND s.client_dn IS NOT NULL")" = 1
{SQL} -c 'INSERT INTO pilot SELECT generate_series(1,100)'
echo WRITTEN
"""


def replay():
    return f"""set -eu
for n in $(seq 1 30); do
  if test "$({SQL} -c 'SELECT pg_is_in_recovery() AND count(*)=100 AND sum(id)=5050 FROM pilot')" = t; then echo REPLAYED; exit 0; fi
  sleep 1
done
exit 1
"""


def promote():
    return f"""set -eu
docker exec -u postgres pilot-db pg_ctl -D /db promote -w -t 40
test "$({SQL} -c 'SELECT NOT pg_is_in_recovery() AND count(*)=100 AND sum(id)=5050 FROM pilot')" = t
{SQL} -c 'INSERT INTO pilot VALUES (101)'
test "$({SQL} -c 'SELECT count(*) FROM pilot')" = 101
echo WRITABLE
"""


def send(call, node, script):
    return call('ssm','send-command',{'InstanceIds':[node], 'DocumentName':'AWS-RunShellScript',
        'Parameters':{'commands':[script], 'executionTimeout':['340']},'TimeoutSeconds':120})['Command']['CommandId']


def receive(call, until, node, command, label):
    output = []
    def poll():
        rows = call('ssm','list-command-invocations',{'CommandId':command,'Details':True})['CommandInvocations']
        if not rows:
            return False
        require(len(rows)==1 and rows[0]['InstanceId']==node, 'unexpected SSM target')
        row = rows[0]
        if row['Status'] in ('Pending','InProgress','Delayed'):
            return False
        require(row['Status']=='Success', label + ' failed')
        plugins = row['CommandPlugins']
        require(len(plugins)==1 and plugins[0]['ResponseCode']==0, label + ' incomplete')
        output.append(plugins[0]['Output'])
        return True
    until(poll, label + ' timeout', 360)
    return output[0]


def wait_peer(call, until, rule):
    desired = rule['IpPermissions'][0]
    require(desired['IpProtocol']=='tcp' and desired['FromPort']==desired['ToPort']==5432,
            'invalid planned port')
    cidr = desired['IpRanges'][0]['CidrIp']
    require(cidr == address(cidr.split('/')[0]) + '/32', 'invalid planned source')
    def ready():
        groups=call('ec2','describe-security-groups',{'GroupIds':[rule['GroupId']]})['SecurityGroups']
        require(len(groups)==1 and groups[0]['GroupId']==rule['GroupId'], 'group mismatch')
        entries=groups[0]['IpPermissions']
        if not entries:
            return False
        item=entries[0]
        require(len(entries)==1 and item['IpProtocol']=='tcp' and item['FromPort']==item['ToPort']==5432
                and [r['CidrIp'] for r in item['IpRanges']]==[cidr]
                and not any(item.get(k) for k in ('Ipv6Ranges','UserIdGroupPairs','PrefixListIds')),
                'unexpected peer scope')
        return True
    until(ready, 'private peer rule unavailable', 300)


def exercise(call, until, hosts, rule, fence):
    nodes = {dict((t['Key'],t['Value']) for t in h['Tags'])['AgenticSecGateRole']:h for h in hosts}
    a,b = nodes['primary'], nodes['standby']
    p,s = address(a['PrivateIpAddress']),address(b['PrivateIpAddress'])
    writer, reader = a['InstanceId'],b['InstanceId']
    require(writer!=reader and p!=s and rule['IpPermissions'][0]['IpRanges']==[{'CidrIp':s+'/32'}],
            'wrong replica binding')
    ca1=send(call,writer,prepare(p,True))
    ca2=send(call,reader,prepare(s,False))
    server_ca=public_ca(receive(call,until,writer,ca1,'primary bootstrap'))
    client_ca=public_ca(receive(call,until,reader,ca2,'standby bootstrap'))
    require(server_ca!=client_ca,'shared identity')
    def run(node,script,marker):
        output=receive(call,until,node,send(call,node,script),marker)
        require(marker in output.splitlines(),'missing evidence '+marker)
    run(writer,boot(p,s,client_ca,True),'READY')
    print('PRIMARY_READY_WAITING_FOR_PRIVATE_PEER',flush=True)
    wait_peer(call,until,rule)
    run(reader,boot(p,s,server_ca,False),'READY')
    run(writer,write_probe(),'WRITTEN')
    run(reader,replay(),'REPLAYED')
    print('MTLS_STREAMING_AND_REPLAY_VERIFIED',flush=True)
    start=time.monotonic()
    fence(call,hosts)
    run(reader,promote(),'WRITABLE')
    print(json.dumps({'status':'PROMOTED_AND_WRITABLE','synthetic_rows_recovered':100,
                      'fence_to_confirmed_write_seconds':round(time.monotonic()-start,3),
                      'replacement_verified':False,'production_rpo_verified':False}))
    return server_ca,client_ca
