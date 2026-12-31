"""Re-establish synchronous replication on a fresh node after verified promotion."""
import re
from admin import aws_pg_pair as pg
from admin.aws_compute_preflight import require


def rotate(ip):
    # Preserve the promoted data directory. Rotate both sides of trust.
    script = pg.prepare(ip, True).split('cd tls\n',1)[1]
    return f"""set -eu
umask 077
test "$({pg.SQL} -c 'SELECT NOT pg_is_in_recovery() AND count(*)=101 FROM pilot')" = t
docker stop -t 40 pilot-db >/dev/null
docker rm pilot-db >/dev/null
cd /var/lib/agentic-pg
mv tls previous
mkdir -m 700 tls
cd tls
""" + script


def resume(ip, replica, client_ca):
    pg.address(ip)
    pg.address(replica)
    require(ip!=replica and re.fullmatch('[A-Za-z0-9+/=]{200,4096}',client_ca),'invalid replacement')
    return f"""set -eu
cd /var/lib/agentic-pg
test -s data/PG_VERSION
echo '{client_ca}' | base64 -d > tls/peer.crt
openssl x509 -in tls/peer.crt -noout -checkend 900 >/dev/null
openssl verify -CAfile previous/ca.crt previous/node.crt >/dev/null
if openssl verify -CAfile tls/peer.crt previous/node.crt >/dev/null 2>&1; then exit 1; fi
chown -R --reference=data tls
chmod 700 tls
printf '%s\\n' 'local all postgres peer' 'hostssl replication agentic_replica {replica}/32 cert' > data/pg_hba.conf
docker run -d --name pilot-db --network host --user postgres --memory 768m --cap-drop ALL --security-opt no-new-privileges -v "$PWD/data:/db:Z" -v "$PWD/tls:/tls:ro,Z" --entrypoint postgres {pg.IMAGE} -D /db -c listen_addresses={ip} -c ssl=on -c ssl_cert_file=/tls/node.crt -c ssl_key_file=/tls/node.key -c ssl_ca_file=/tls/peer.crt -c synchronous_standby_names=pilot >/dev/null
for i in $(seq 1 40); do
  if test "$({pg.SQL} -c 'SELECT NOT pg_is_in_recovery() AND count(*)=101 FROM pilot' 2>/dev/null)" = t; then echo ROTATED; exit 0; fi
  sleep 1
done
exit 1
"""


def sync_probe(replica):
    pg.address(replica)
    return f"""set -eu
for i in $(seq 1 30); do
  if test "$({pg.SQL} -c "SELECT count(*) FROM pg_stat_replication r JOIN pg_stat_ssl s USING(pid) WHERE r.client_addr='{replica}' AND r.application_name='pilot' AND r.state='streaming' AND r.sync_state='sync' AND s.ssl AND s.client_dn IS NOT NULL")" = 1; then
    timeout 25 {pg.SQL} -c 'SET synchronous_commit=remote_apply' -c 'INSERT INTO pilot VALUES (102)'
    echo SYNC_APPLIED
    exit 0
  fi
  sleep 1
done
exit 1
"""


def check_replica():
    return f"""set -eu
test "$({pg.SQL} -c 'SELECT pg_is_in_recovery() AND count(*)=102 AND min(id)=1 AND max(id)=102 FROM pilot')" = t
test "$({pg.SQL} -c 'SHOW transaction_read_only')" = on
echo REJOINED
"""


def rejoin(run, promoted, replacement, old_cas):
    require(promoted != replacement and len(set(old_cas))==2,'invalid previous pair')
    fresh=pg.public_ca(run(replacement,pg.prepare(replacement,False),'PUBLIC_CA='))
    require(fresh not in old_cas,'reused replica identity')
    server=pg.public_ca(run(promoted,rotate(promoted),'PUBLIC_CA='))
    require(server not in old_cas and server!=fresh,'reused writer identity')
    run(promoted,resume(promoted,replacement,fresh),'ROTATED')
    run(replacement,pg.boot(promoted,replacement,server,False),'READY')
    run(promoted,sync_probe(replacement),'SYNC_APPLIED')
    run(replacement,check_replica(),'REJOINED')
