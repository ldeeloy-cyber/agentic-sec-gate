import subprocess
import unittest
from unittest.mock import patch
from admin import aws_pg_pair as pg


class PgPair(unittest.TestCase):
    def setUp(self):
        self.rule={'GroupId':'sg-demo','IpPermissions':[{'IpProtocol':'tcp','FromPort':5432,
            'ToPort':5432,'IpRanges':[{'CidrIp':'10.177.0.70/32'}]}]}
        self.nodes=[{'InstanceId':r,'PrivateIpAddress':ip,'Tags':[{'Key':'AgenticSecGateRole','Value':r}]}
                    for r,ip in [('primary','10.177.0.10'),('standby','10.177.0.70')]]

    def test_shell_and_address(self):
        for server in (True,False):
            for script in [pg.prepare('10.177.0.10',server),
                           pg.boot('10.177.0.10','10.177.0.70','A'*350,server),
                           pg.write_probe(),pg.replay(),pg.promote()]:
                subprocess.run(['bash','-n'],input=script,text=True,check=True)
        with self.assertRaises(ValueError):
            pg.prepare('203.0.113.1',True)
        with self.assertRaises(ValueError):
            pg.public_ca('PUBLIC_CA='+'A'*300)

    def test_extra_sources_blocked(self):
        def check(fetch,*args):
            self.assertTrue(fetch())
        def api(*args):
            return {'SecurityGroups':[self.rule]}
        pg.wait_peer(api,check,self.rule)
        self.rule['IpPermissions'][0]['Ipv6Ranges']=[{'CidrIpv6':'::/0'}]
        with self.assertRaises(ValueError):
            pg.wait_peer(api,check,self.rule)

    def test_order(self):
        for failure in ('REPLAYED','FENCE',None):
            stages=[]
            def receive(*args):
                label=args[-1]
                stages.append(label)
                if label==failure:
                    raise ValueError(label)
                return label
            def fence(*args):
                stages.append('FENCE')
                if failure=='FENCE':
                    raise ValueError('FENCE')
            with patch.object(pg,'send',return_value='cmd'),patch.object(pg,'receive',side_effect=receive),patch.object(pg,'public_ca',side_effect=['A'*300,'B'*300]),patch.object(pg,'wait_peer'):
                if failure:
                    with self.assertRaisesRegex(ValueError,failure):
                        pg.exercise(None,None,self.nodes,self.rule,fence)
                    self.assertNotIn('WRITABLE',stages)
                    if failure=='REPLAYED':
                        self.assertNotIn('FENCE',stages)
                else:
                    pg.exercise(None,None,self.nodes,self.rule,fence)
                    self.assertEqual(stages[-4:],['WRITTEN','REPLAYED','FENCE','WRITABLE'])
