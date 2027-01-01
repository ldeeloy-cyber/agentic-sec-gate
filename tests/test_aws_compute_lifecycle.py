import copy
import unittest
from datetime import datetime, timedelta, timezone
from admin.aws_compute_lifecycle import launch_spec, verify_pair, inventory, TAG_KEY, TAG

NOW = datetime(2026, 12, 30, 12, tzinfo=timezone.utc)
END = NOW + timedelta(hours=1)
ARN = 'arn:aws:sts::123456789012:assumed-role/AgenticSecGateComputeCleanup/compute-cleanup-1-1'
TAGS = [{'Key': TAG_KEY, 'Value': TAG}]
FIXTURE = {'get-caller-identity': {'Arn': ARN}, 'describe-vpcs': {'Vpcs': []},
    'describe-subnets': {'Subnets': []}, 'describe-security-groups': {'SecurityGroups': []},
    'describe-route-tables': {'RouteTables': []}, 'describe-internet-gateways': {'InternetGateways': []},
    'describe-volumes': {'Volumes': []}, 'describe-network-interfaces': {'NetworkInterfaces': []},
    'describe-addresses': {'Addresses': []}, 'describe-instances': {'Reservations': []}}

class TestLifecycle(unittest.TestCase):
    def spec(self,node='ha-primary', end=END):
        return launch_spec(node,'subnet-0123456789abcdef0','sg-0123456789abcdef0',NOW,end,'synthetic-token-0001')
    def inv(self,f):
        return inventory(lambda s,o,r,*a:f[o],ARN)
    def test_ha_secure_spec(self):
        s=self.spec()
        self.assertEqual(s['InstanceType'],'t3.small')
        self.assertEqual(s['CreditSpecification']['CpuCredits'],'standard')
        self.assertEqual(s['MinCount'],1)
        self.assertEqual(s['MaxCount'],1)
        self.assertEqual(s['InstanceInitiatedShutdownBehavior'],'terminate')
        self.assertEqual(s['MetadataOptions']['HttpTokens'],'required')
        self.assertNotIn('KeyName',s)
        self.assertFalse(s['Monitoring']['Enabled'])
        disk=s['BlockDeviceMappings'][0]['Ebs']
        self.assertTrue(disk['Encrypted'] and disk['DeleteOnTermination'])
        self.assertEqual(disk['VolumeSize'],16)
        self.assertIn('Persistent=true',s['UserData'])
        self.assertIn('2026-12-30 13:00:00 UTC',s['UserData'])
        self.assertIn('poweroff --no-block',s['UserData'])
    def test_siem_spec(self):
        s=self.spec('siem-indexer')
        self.assertEqual(s['InstanceType'],'m7i-flex.large')
        self.assertEqual(s['BlockDeviceMappings'][0]['Ebs']['VolumeSize'],40)
        self.assertNotIn('CreditSpecification',s)
    def test_overlong(self):
        with self.assertRaises(ValueError): self.spec(end=NOW+timedelta(hours=3))
    def test_past(self):
        with self.assertRaises(ValueError): self.spec(end=NOW)
    def test_unknown(self):
        with self.assertRaises(ValueError): self.spec('other')
    def test_bad_subnet(self):
        with self.assertRaises(ValueError): launch_spec('ha-primary','sg-0123456789abcdef0','sg-0123456789abcdef0',NOW,END,'synthetic-token-0001')
    def test_pairs(self):
        self.assertTrue(verify_pair(['ha-primary','ha-standby']))
        self.assertTrue(verify_pair(['siem-manager','siem-indexer']))
        self.assertTrue(verify_pair(['ha-standby','ha-replacement'],True))
    def test_no_three(self):
        with self.assertRaises(ValueError): verify_pair(['ha-primary','ha-standby','ha-replacement'],True)
    def test_no_mixed(self):
        with self.assertRaises(ValueError): verify_pair(['ha-primary','siem-indexer'])
    def test_no_unfenced_replacement(self):
        with self.assertRaises(ValueError): verify_pair(['ha-standby','ha-replacement'])
    def test_no_original_with_replacement(self):
        with self.assertRaises(ValueError): verify_pair(['ha-primary','ha-replacement'],True)
    def test_empty(self):
        x=self.inv(FIXTURE)
        self.assertEqual(x['status'],'NO_TAGGED_RESIDUE_OBSERVED')
        self.assertFalse(x['deletion_performed'])
    def test_orphan_disk(self):
        f=copy.deepcopy(FIXTURE);f['describe-volumes']['Volumes']=[{'Tags':TAGS}]
        self.assertEqual(self.inv(f)['status'],'TAGGED_RESIDUE_FOUND')
    def test_wrong_account(self):
        f=copy.deepcopy(FIXTURE);f['get-caller-identity']['Arn']='root'
        with self.assertRaises(ValueError):self.inv(f)
    def test_untagged(self):
        f=copy.deepcopy(FIXTURE);f['describe-vpcs']['Vpcs']=[{'VpcId':'vpc-test','Tags':[]}]
        with self.assertRaises(ValueError):self.inv(f)
    def test_foreign_vpc(self):
        f=copy.deepcopy(FIXTURE);f['describe-subnets']['Subnets']=[{'VpcId':'vpc-other','Tags':TAGS}]
        with self.assertRaises(ValueError):self.inv(f)
    def test_eip_not_authorized(self):
        f=copy.deepcopy(FIXTURE);f['describe-addresses']['Addresses']=[{'Tags':TAGS}]
        with self.assertRaises(ValueError):self.inv(f)
    def test_interface_tagset_and_scope(self):
        f=copy.deepcopy(FIXTURE)
        f['describe-vpcs']['Vpcs']=[{'VpcId':'vpc-pilot','Tags':TAGS}]
        interface={'VpcId':'vpc-pilot','TagSet':TAGS}
        f['describe-network-interfaces']['NetworkInterfaces']=[interface]
        self.assertEqual(self.inv(f)['counts']['interfaces'],1)
        for invalid in ({'VpcId':'vpc-pilot','Tags':TAGS},
                        {'VpcId':'vpc-pilot','TagSet':[]},
                        {'VpcId':'vpc-pilot','TagSet':TAGS+[{'Key':TAG_KEY,'Value':'other'}]},
                        {'VpcId':'vpc-other','TagSet':TAGS}):
            f['describe-network-interfaces']['NetworkInterfaces']=[invalid]
            with self.assertRaises(ValueError):
                self.inv(f)
        f['describe-network-interfaces']['NetworkInterfaces']=[]
        self.assertEqual(self.inv(f)['counts']['interfaces'],0)

    def test_terminated_not_residue(self):
        f=copy.deepcopy(FIXTURE)
        f['describe-instances']['Reservations']=[{'Instances':[{'Tags':TAGS,'State':{'Name':'terminated'},'InstanceType':'t3.small'}]}]
        self.assertEqual(self.inv(f)['status'],'NO_TAGGED_RESIDUE_OBSERVED')

if __name__=='__main__': unittest.main()
