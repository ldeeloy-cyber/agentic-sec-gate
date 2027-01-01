import copy
import unittest
from datetime import datetime, timezone
from admin.aws_compute_preflight import evaluate, AMI, OWNER, TYPES, DEADLINE

NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)
ARN = 'arn:aws:sts::123456789012:assumed-role/AgenticSecGateComputeProvision/compute-1-1'
ZONES = ['us-east-2a', 'us-east-2b']
FIXTURE = {
    'get-caller-identity': {'Arn': ARN},
    'get-account-plan-state': {'accountPlanType':'FREE','accountPlanStatus':'ACTIVE',
        'accountPlanRemainingCredits':{'unit':'USD','amount':100},
        'accountPlanExpirationDate':'2027-06-01T00:00:00Z'},
    'get-service-quota': {'Quota': {'Value':5}},
    'describe-instances': {'Reservations':[]},
    'get-parameter': {'Parameter':{'Value':AMI}},
    'describe-images': {'Images':[{'ImageId':AMI,'OwnerId':OWNER,'State':'available','FreeTierEligible':True,
        'Architecture':'x86_64','RootDeviceType':'ebs','RootDeviceName':'/dev/xvda',
        'BlockDeviceMappings':[{'DeviceName':'/dev/xvda','Ebs':{'VolumeSize':8}}]}]},
    'describe-instance-types': {'InstanceTypes':[{'InstanceType':t,'FreeTierEligible':True,
        'VCpuInfo':{'DefaultVCpus':2},'MemoryInfo':{'SizeInMiB':m},
        'ProcessorInfo':{'SupportedArchitectures':['x86_64']},'SupportedUsageClasses':['on-demand']}
        for t,m in TYPES.items()]},
    'describe-availability-zones': {'AvailabilityZones':[{'ZoneName':z,'RegionName':'us-east-2',
        'State':'available','ZoneType':'availability-zone'} for z in ZONES]},
    'describe-instance-type-offerings': {'InstanceTypeOfferings':[{'InstanceType':t,'Location':z}
        for t in TYPES for z in ZONES]},
    'describe-vpcs': {'Vpcs':[]}
}

class TestPreflight(unittest.TestCase):
    def setUp(self):
        self.fixture=copy.deepcopy(FIXTURE)
    def run_gate(self, now=NOW):
        return evaluate(lambda s,o,r,*a:self.fixture[o], ARN, now)
    def test_pass_5vcpu(self):
        result=self.run_gate()
        self.assertEqual(result['maximum_parallel_hosts'],2)
        self.assertFalse(result['compute_launched'])
    def test_paid(self):
        self.fixture['get-account-plan-state']['accountPlanType']='PAID'
        with self.assertRaises(ValueError): self.run_gate()
    def test_low_credit(self):
        self.fixture['get-account-plan-state']['accountPlanRemainingCredits']['amount']=9
        with self.assertRaises(ValueError): self.run_gate()
    def test_low_quota(self):
        self.fixture['get-service-quota']['Quota']['Value']=3
        with self.assertRaises(ValueError): self.run_gate()
    def test_occupied(self):
        self.fixture['describe-instances']['Reservations']=[{'Instances':[{'InstanceId':'synthetic'}]}]
        with self.assertRaises(ValueError): self.run_gate()
    def test_wrong_role(self):
        self.fixture['get-caller-identity']['Arn']='other'
        with self.assertRaises(ValueError): self.run_gate()
    def test_ami_changed(self):
        self.fixture['get-parameter']['Parameter']['Value']='other'
        with self.assertRaises(ValueError): self.run_gate()
    def test_ami_ineligible(self):
        self.fixture['describe-images']['Images'][0]['FreeTierEligible']=False
        with self.assertRaises(ValueError): self.run_gate()
    def test_type_ineligible(self):
        self.fixture['describe-instance-types']['InstanceTypes'][0]['FreeTierEligible']=False
        with self.assertRaises(ValueError): self.run_gate()
    def test_one_zone(self):
        self.fixture['describe-instance-type-offerings']['InstanceTypeOfferings'].pop()
        with self.assertRaises(ValueError): self.run_gate()
    def test_two_common_but_wrong_configured_zones(self):
        for z in self.fixture['describe-availability-zones']['AvailabilityZones']:
            if z['ZoneName'] == 'us-east-2b':
                z['ZoneName'] = 'us-east-2c'
        for offer in self.fixture['describe-instance-type-offerings']['InstanceTypeOfferings']:
            if offer['Location'] == 'us-east-2b':
                offer['Location'] = 'us-east-2c'
        with self.assertRaisesRegex(ValueError, 'configured standard AZ pair unavailable'):
            self.run_gate()

    def test_orphan_vpc(self):
        self.fixture['describe-vpcs']['Vpcs']=[{}]
        with self.assertRaises(ValueError): self.run_gate()
    def test_expired_window(self):
        with self.assertRaises(ValueError): self.run_gate(DEADLINE)
    def test_expired_plan(self):
        self.fixture['get-account-plan-state']['accountPlanExpirationDate']='2026-12-30T00:00:00Z'
        with self.assertRaises(ValueError): self.run_gate()

if __name__=='__main__': unittest.main()
