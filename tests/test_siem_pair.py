import hashlib
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from admin import aws_siem_pair as pilot
from integrations.wazuh.pair_transport import receiver, sender
from integrations.wazuh.relay import validate


class Transport(unittest.TestCase):
    def test_invalid_batches(self):
        for rows in ([],[{}]*3,[{'tenant':'alpha','outcome':'DENY','rule':'110101','id':'a'*64}]*3):
            with self.assertRaises(ValueError):
                validate(rows)

    def test_private_scripts(self):
        for side in (True,False):
            for script in (pilot.prepare('10.177.0.10',side),pilot.stage('10.177.0.70','10.177.0.10','A'*500,side)):
                self.assertLess(len(script.encode()),20000)
                subprocess.run(['bash','-n'],input=script,text=True,check=True)
        with self.assertRaises(ValueError):
            pilot.prepare('203.0.113.2',True)

    def test_authenticated_drop_and_retry(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            a,b=root/'client',root/'server'
            ip='127.0.0.1'
            for d in (a,b):
                d.mkdir(mode=0o700)
                subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                    '-subj','/CN='+d.name,'-addext','subjectAltName=IP:'+ip,
                    '-keyout',str(d/'node.key'),'-out',str(d/'node.crt')],capture_output=True,check=True)
            for left,right in ((a,b),(b,a)):
                (left/'peer.crt').write_bytes((right/'node.crt').read_bytes())
            src,dst=a/'payload',b/'payload'
            data=[dict(tenant=t,rule=r,id=f'{i:064x}',outcome='STOPPED' if r=='110103' else 'DENY')
                  for i,(t,r) in enumerate([('alpha','110103'),('alpha','110105'),('beta','110101')])]
            src.write_text(json.dumps(data))
            with socket.socket() as probe:
                probe.bind((ip,0))
                port=probe.getsockname()[1]
            with ThreadPoolExecutor(1) as pool:
                pending=pool.submit(receiver,ip,ip,b,dst,port)
                time.sleep(.1)
                digest=sender(ip,a,src,port)
                self.assertEqual(digest,pending.result(timeout=10))
                self.assertEqual(digest,hashlib.sha256(dst.read_bytes()).hexdigest())
