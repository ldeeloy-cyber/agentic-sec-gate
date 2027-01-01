import unittest
from datetime import datetime, timezone, timedelta
from admin.aws_compute_lifecycle import TAG, TAG_KEY
from admin.aws_private_pair import peer_rule, siem_pair
from admin.aws_ha_pair import initial_pair


class PairTest(unittest.TestCase):
    def setUp(self):
        self.sg = 'sg-' + '1'*17
        self.sha = 'a'*40
        now = datetime(2026, 12, 30, tzinfo=timezone.utc)
        self.args = ('subnet-11111111', 'subnet-22222222', self.sg, now,
                     now + timedelta(minutes=30), 'pilot-test-00001', self.sha)
        self.group = dict(GroupId=self.sg, GroupName='pilot', IpPermissions=[], VpcId='vpc-test',
                          Tags=[dict(Key=TAG_KEY, Value=TAG)])

    def prepare(self, builder):
        hosts, enis = [], []
        for i, spec in enumerate(builder(*self.args).values()):
            common = dict(VpcId='vpc-test', PrivateIpAddress=('10.177.0.10', '10.177.0.70')[i])
            groups = [dict(GroupId=self.sg)]
            hosts.append(dict(**common, InstanceId=str(i), State=dict(Name='running'),
                         SubnetId=self.args[i], Placement=dict(AvailabilityZone='us-east-2'+'ab'[i]),
                         SecurityGroups=groups, MetadataOptions=dict(HttpTokens='required'),
                         Tags=spec['TagSpecifications'][0]['Tags']))
            enis.append(dict(**common, Groups=groups, Attachment=dict(InstanceId=str(i))))
            if builder is siem_pair:
                self.assertEqual(spec['InstanceType'], 'm7i-flex.large')
                self.assertEqual(spec['BlockDeviceMappings'][0]['Ebs']['VolumeSize'], 40)
                self.assertTrue(all(sum(t['Key']=='AgenticSecGateSource' for t in r['Tags']) == 1
                                    for r in spec['TagSpecifications']))
        return hosts, enis

    def test_peers(self):
        for phase, builder, port, ip in [('ha', initial_pair, 5432, '10.177.0.70'),
                                        ('siem', siem_pair, 9200, '10.177.0.10')]:
            hosts, enis = self.prepare(builder)
            rule = peer_rule(phase, self.sha, hosts[::-1], self.group, enis)
            self.assertEqual(rule['IpPermissions'], [dict(IpProtocol='tcp', FromPort=port,
                             ToPort=port, IpRanges=[dict(CidrIp=ip+'/32')])])

    def test_reject_drift(self):
        hosts, enis = self.prepare(initial_pair)
        for phase, sha, group, interfaces in [
                ('siem', self.sha, self.group, enis), ('ha', 'b'*40, self.group, enis),
                ('ha', self.sha, dict(self.group, IpPermissions=[{}]), enis),
                ('ha', self.sha, self.group, enis+enis)]:
            with self.assertRaises(ValueError):
                peer_rule(phase, sha, hosts, group, interfaces)
        hosts[1]['PrivateIpAddress'] = enis[1]['PrivateIpAddress'] = '203.0.113.7'
        with self.assertRaises(ValueError):
            peer_rule('ha', self.sha, hosts, self.group, enis)
