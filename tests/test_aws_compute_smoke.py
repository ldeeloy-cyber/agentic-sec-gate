import unittest
from unittest.mock import patch
from datetime import datetime, timezone
from admin.aws_compute_smoke import identity, provision, cleanup, TAG, TAG_KEY

ACCOUNT='123456789012'
RUN='123'
ATTEMPT='1'
NOW=datetime(2026,12,30,12,tzinfo=timezone.utc)
TAGS=[{'Key':TAG_KEY,'Value':TAG}]

def arn(phase):
    return f'arn:aws:sts::{ACCOUNT}:assumed-role/AgenticSecGateCompute{phase.title()}/compute-{phase}-{RUN}-{ATTEMPT}'

class TestSmoke(unittest.TestCase):
    def test_wrong_identity(self):
        with self.assertRaises(ValueError): identity(lambda *a:{'Arn':'root'},'cleanup',ACCOUNT,RUN,ATTEMPT)
    def test_provision_empty_preflight_failure(self):
        operations=[]
        def call(s,o,p=None):
            operations.append(o)
            return {'Arn':arn('provision')}
        with patch('admin.aws_compute_smoke.evaluate',side_effect=ValueError('blocked')):
            with self.assertRaises(ValueError): provision(call,None,ACCOUNT,RUN,ATTEMPT,NOW)
        self.assertEqual(operations,['get-caller-identity'])
    def test_provision_two_hosts_no_ingress(self):
        ops=[]; launches=[]
        def call(service,op,p=None):
            ops.append(op)
            if op=='get-caller-identity': return {'Arn':arn('provision')}
            if op=='create-vpc':return {'Vpc':{'VpcId':'vpc-0123456789abcdef0'}}
            if op=='describe-vpcs':return {'Vpcs':[{'State':'available','Tags':TAGS}]}
            if op=='create-internet-gateway':return {'InternetGateway':{'InternetGatewayId':'igw-0123456789abcdef0'}}
            if op=='create-route-table':return {'RouteTable':{'RouteTableId':'rtb-0123456789abcdef0'}}
            if op=='create-security-group':return {'GroupId':'sg-0123456789abcdef0'}
            if op=='describe-security-groups':return {'SecurityGroups':[{'VpcId':'vpc-0123456789abcdef0','Tags':TAGS,'IpPermissions':[]}]}
            if op=='create-subnet':return {'Subnet':{'SubnetId':'subnet-0123456789abcdef'+str(len(launches))}}
            if op=='describe-subnets':return {'Subnets':[{'State':'available','Tags':TAGS}]}
            if op=='run-instances':
                launches.append(p)
                return {'Instances':[{'Tags':TAGS}]}
            if op in ('modify-vpc-attribute','attach-internet-gateway','create-route','associate-route-table'):return {}
            raise AssertionError(op)
        with patch('admin.aws_compute_smoke.evaluate'),patch('admin.aws_compute_smoke.inventory',return_value={'status':'NO_TAGGED_RESIDUE_OBSERVED'}):
            provision(call,None,ACCOUNT,RUN,ATTEMPT,NOW)
        self.assertEqual(len(launches),2)
        self.assertNotIn('authorize-security-group-ingress',ops)
        self.assertEqual(len({x['NetworkInterfaces'][0]['SubnetId'] for x in launches}),2)
        self.assertTrue(all(x['InstanceInitiatedShutdownBehavior']=='terminate' and x['MinCount']==x['MaxCount']==1 for x in launches))

    def test_cleanup_no_residue(self):
        ops=[]
        def call(s,o,p=None):
            ops.append(o)
            if o=='get-caller-identity': return {'Arn':arn('cleanup')}
            key={'describe-vpcs':'Vpcs','describe-instances':'Reservations','describe-network-interfaces':'NetworkInterfaces',
                'describe-volumes':'Volumes','describe-route-tables':'RouteTables','describe-subnets':'Subnets',
                'describe-security-groups':'SecurityGroups','describe-internet-gateways':'InternetGateways'}[o]
            return {key:[]}
        with patch('admin.aws_compute_smoke.inventory',return_value={'status':'NO_TAGGED_RESIDUE_OBSERVED'}):
            cleanup(call,None,ACCOUNT,RUN,ATTEMPT)
        self.assertFalse(any(o.startswith(('delete','terminate','detach','disassociate')) for o in ops))
    def test_cleanup_foreign_resource_refused(self):
        def call(s,o,p=None):
            if o=='get-caller-identity': return {'Arn':arn('cleanup')}
            if o=='describe-vpcs': return {'Vpcs':[{'VpcId':'vpc-other','Tags':[]}]}
            raise AssertionError(o)
        with patch('admin.aws_compute_smoke.inventory',return_value={'status':'NO_TAGGED_RESIDUE_OBSERVED'}):
            with self.assertRaises(ValueError): cleanup(call,None,ACCOUNT,RUN,ATTEMPT)
    def test_cleanup_subnets_before_route_table(self):
        v='vpc-pilot'; sub='subnet-pilot'; route='rtb-pilot'
        ops=[]; remaining={'subnet':True,'route':True}
        def call(s,o,p=None):
            ops.append(o)
            if o=='get-caller-identity':return {'Arn':arn('cleanup')}
            if o=='describe-vpcs':return {'Vpcs':[{'VpcId':v,'Tags':TAGS}]}
            if o=='describe-instances':return {'Reservations':[]}
            if o=='describe-volumes':return {'Volumes':[]}
            if o=='describe-network-interfaces':return {'NetworkInterfaces':[]}
            if o=='describe-subnets':return {'Subnets':[{'VpcId':v,'SubnetId':sub,'Tags':TAGS}] if remaining['subnet'] else []}
            if o=='describe-route-tables':return {'RouteTables':[{'VpcId':v,'RouteTableId':route,'Tags':TAGS,'Associations':[{'Main':False,'SubnetId':sub}] if remaining['subnet'] else []}] if remaining['route'] else []}
            if o=='delete-subnet':remaining['subnet']=False;return {}
            if o=='delete-route-table':
                self.assertFalse(remaining['subnet']);remaining['route']=False;return {}
            if o=='describe-security-groups':return {'SecurityGroups':[]}
            if o=='describe-internet-gateways':return {'InternetGateways':[]}
            if o=='delete-vpc':return {}
            raise AssertionError(o)
        with patch('admin.aws_compute_smoke.inventory',return_value={'status':'NO_TAGGED_RESIDUE_OBSERVED'}):
            cleanup(call,None,ACCOUNT,RUN,ATTEMPT)
        self.assertLess(ops.index('delete-subnet'),ops.index('delete-route-table'))
        self.assertNotIn('disassociate-route-table',ops)

    def test_cleanup_rejects_foreign_association(self):
        v='vpc-pilot'; ops=[]
        def call(s,o,p=None):
            ops.append(o)
            if o=='get-caller-identity':return {'Arn':arn('cleanup')}
            if o=='describe-vpcs':return {'Vpcs':[{'VpcId':v,'Tags':TAGS}]}
            if o=='describe-instances':return {'Reservations':[]}
            if o=='describe-volumes':return {'Volumes':[]}
            if o=='describe-network-interfaces':return {'NetworkInterfaces':[]}
            if o=='describe-subnets':return {'Subnets':[{'VpcId':v,'SubnetId':'subnet-pilot','Tags':TAGS}]}
            if o=='describe-route-tables':return {'RouteTables':[{'VpcId':v,'RouteTableId':'rtb-pilot','Tags':TAGS,'Associations':[{'Main':False,'SubnetId':'subnet-other'}]}]}
            raise AssertionError(o)
        with patch('admin.aws_compute_smoke.inventory',return_value={'status':'TAGGED_RESIDUE_FOUND'}):
            with self.assertRaises(ValueError):cleanup(call,None,ACCOUNT,RUN,ATTEMPT)
        self.assertNotIn('delete-subnet',ops)
        self.assertNotIn('delete-route-table',ops)

    def test_cleanup_stops_if_inventory_fails(self):
        ops=[]
        def call(s,o,p=None):
            ops.append(o);return {'Arn':arn('cleanup')}
        with patch('admin.aws_compute_smoke.inventory',side_effect=ValueError('blocked')):
            with self.assertRaises(ValueError): cleanup(call,None,ACCOUNT,RUN,ATTEMPT)
        self.assertEqual(ops,['get-caller-identity'])

if __name__=='__main__':unittest.main()
