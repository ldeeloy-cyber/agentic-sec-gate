import copy
from datetime import datetime,timezone,timedelta
import os
import tempfile
import unittest
from unittest.mock import patch
from admin import aws_rejoin as a
from admin.aws_compute_smoke import PAIR_SOURCE

class TestReplacement(unittest.TestCase):
    def setUp(self):
        self.now=datetime(2026,12,31,16,tzinfo=timezone.utc)
        self.end=self.now+timedelta(minutes=24)
        self.run='987654321'
        self.sg='sg-0123456789abcdef0'
        self.launches=[]
        self.rows=[]
        for n,role in enumerate(('primary','standby','ha-replacement')):
            tags={a.TAG_KEY:a.TAG,a.SUNSET:self.end.isoformat(),'AgenticSecGateRole':role,
                  'AgenticSecGateSource':PAIR_SOURCE}
            self.rows.append(dict(InstanceId='i-'+str(n),State={'Name':'terminated' if n==0 else 'running'},
                Tags=[{'Key':k,'Value':v} for k,v in tags.items()],ImageId=a.AMI,InstanceType='t3.small',
                VpcId='vpc-pilot',ClientToken='compute-pair-'+self.run+'-1-'+role,
                PrivateIpAddress=['10.177.0.10','10.177.0.70','10.177.0.25'][n],
                SecurityGroups=[{'GroupId':self.sg}],SubnetId='subnet-1234567'+str(n%2),
                Placement={'AvailabilityZone':a.AZS[n%2]},MetadataOptions={'HttpTokens':'required'},
                BlockDeviceMappings=[{'Ebs':{'DeleteOnTermination':True}}]))
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'RUNNER_TEMP':d}):
            a.checkpoint(self.run,self.rows[:2],['ca1','ca2'])
            self.plan=a.read_plan(self.run)
            with self.assertRaises(FileExistsError):
                a.checkpoint(self.run,self.rows[:2],['ca1','ca2'])

    def call(self,service,operation,params):
        if operation=='describe-instances':
            return {'Reservations':[{'Instances':[self.rows[1]]}]}
        if operation=='describe-subnets':
            return {'Subnets':[dict(Tags=self.rows[0]['Tags'],VpcId='vpc-pilot',AvailabilityZone=a.AZS[0],CidrBlock='10.177.0.0/26')]}
        if operation=='run-instances':
            self.launches.append(params)
            return {'Instances':[self.rows[2]]}
        raise AssertionError(operation)

    def launch(self,now=None):
        plan=lambda *args:dict(accountPlanType='FREE',accountPlanStatus='ACTIVE',
                               accountPlanRemainingCredits=dict(unit='USD',amount=10))
        a.replace(self.call,plan,self.plan,self.rows[:2],now or self.now,PAIR_SOURCE,self.end+timedelta(minutes=30))

    def test_bounded_replacement(self):
        self.launch()
        spec,=self.launches
        self.assertEqual(spec['MaxCount'],1)
        self.assertEqual(spec['InstanceInitiatedShutdownBehavior'],'terminate')
        self.assertEqual(spec['NetworkInterfaces'][0]['PrivateIpAddress'],'10.177.0.25')
        for item in spec['TagSpecifications']:
            tags={x['Key']:x['Value'] for x in item['Tags']}
            self.assertEqual(tags[a.SUNSET],self.plan['expires'])
            self.assertEqual(tags['AgenticSecGateSource'],PAIR_SOURCE)
            self.assertEqual(tags['AgenticSecGateRole'],'ha-replacement')
        self.assertEqual(len(a.validate(self.plan,self.rows,PAIR_SOURCE,True)),2)

    def test_no_duplicate_no_unfenced_no_late_launch(self):
        with self.assertRaises(ValueError):
            a.validate(self.plan,self.rows,PAIR_SOURCE,False)
        with self.assertRaises(ValueError):
            self.launch(self.now+timedelta(minutes=10))
        self.rows[0]['State']['Name']='shutting-down'
        with self.assertRaises(ValueError):
            self.launch()
        self.assertFalse(self.launches)

    def test_identity_or_disk_drift(self):
        for field,value in [('ClientToken','other'),('PrivateIpAddress','10.177.0.10'),
                            ('BlockDeviceMappings',[]),('VpcId','other')]:
            rows=copy.deepcopy(self.rows)
            rows[2][field]=value
            with self.assertRaises(ValueError):
                a.validate(self.plan,rows,PAIR_SOURCE,True)
