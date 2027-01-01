"""Exercise the same SQL, certificate and container commands on an isolated CI bridge."""
from pathlib import Path
import subprocess
import tempfile

from admin import aws_pg_pair as pg


def main():
    net='agentic-pg-rehearsal'
    a,b='10.177.0.10','10.177.0.70'
    def docker(*args):
        subprocess.run(['docker',*args],check=True,timeout=300)
    docker('pull',pg.IMAGE)
    docker('network','create','--internal','--subnet','10.177.0.0/25',net)
    try:
        with tempfile.TemporaryDirectory() as directory:
            root='/var/tmp/pg-rehearsal-'+Path(directory).name
            subprocess.run(['sudo','mkdir','-m','700',root],check=True)
            def run(ip,script,expected):
                name='pilot-db-'+ip.split('.')[-1]
                local=(script.replace(pg.PREP,'set -eu\numask 077\n')
                       .replace('pilot-db',name)
                       .replace('/var/lib/agentic-pg',root+'/'+name)
                       .replace('--network host','--network '+net+' --ip '+ip))
                # The base backup container exits before the replica starts.
                result=subprocess.run(['sudo','bash','-c',local],text=True,stdout=subprocess.PIPE,timeout=150)
                if result.returncode or expected not in result.stdout:
                    subprocess.run(['docker','logs','--tail','15',name],check=False)
                    raise RuntimeError('rehearsal failed: '+expected)
                return result.stdout
            ca1=pg.public_ca(run(a,pg.prepare(a,True),'PUBLIC_CA='))
            ca2=pg.public_ca(run(b,pg.prepare(b,False),'PUBLIC_CA='))
            run(a,pg.boot(a,b,ca2,True),'READY')
            run(b,pg.boot(a,b,ca1,False),'READY')
            run(a,pg.write_probe(),'WRITTEN')
            run(b,pg.replay(),'REPLAYED')
            docker('rm','-f','pilot-db-10')
            run(b,pg.promote(),'WRITABLE')
            print('SINGLE_RUNNER_MTLS_REPLAY_PROMOTION_OK',flush=True)
            from admin.pg_rejoin import rejoin
            rejoin(run,b,'10.177.0.11',(ca1,ca2))
            print('SINGLE_RUNNER_FRESH_IDENTITY_SYNC_REJOIN_102_OK',flush=True)
    finally:
        subprocess.run(['docker','rm','-f','pilot-db-10','pilot-db-70','pilot-db-11'],check=False)
        docker('network','rm',net)


if __name__=='__main__':
    main()
