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
        self.check_pair('ha', 't3.small', 16)
        self.check_pair('siem', 'm7i-flex.large', 40)

    def test_siem_extension_boundary(self):
        last=datetime(2027,1,1,0,50,tzinfo=timezone.utc)
        self.check_pair("siem","m7i-flex.large",40,last)
        with patch("admin.aws_compute_smoke.evaluate"),patch("admin.aws_compute_smoke.inventory",
                return_value={"status":"NO_TAGGED_RESIDUE_OBSERVED"}):
            for mode,now in [("ha",last),("siem",last.replace(second=1))]:
                with self.assertRaisesRegex(ValueError,"insufficient provision window"):
                    provision(lambda *args:{"Arn":arn("provision")},None,ACCOUNT,RUN,ATTEMPT,now,mode)

    def check_pair(self, mode, shape, size, now=NOW):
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
            if op=='create-subnet':return {'Subnet':{'SubnetId':'subnet-0123456789abcdef'+str(ops.count('create-subnet'))}}
            if op=='describe-subnets':return {'Subnets':[{'State':'available','Tags':TAGS}]}
            if op=='run-instances':
                launches.append(p)
                return {'Instances':[{'Tags':TAGS}]}
            if op in ('modify-vpc-attribute','attach-internet-gateway','create-route','associate-route-table'):return {}
            raise AssertionError(op)
        with patch('admin.aws_compute_smoke.evaluate'),patch('admin.aws_compute_smoke.inventory',return_value={'status':'NO_TAGGED_RESIDUE_OBSERVED'}):
            provision(call,None,ACCOUNT,RUN,ATTEMPT,now,mode)
        self.assertEqual(len(launches),2)
        for spec in launches:
            self.assertEqual(spec['InstanceType'],shape)
            self.assertEqual(spec['BlockDeviceMappings'][0]['Ebs']['VolumeSize'],size)
            for resource in spec['TagSpecifications']:
                self.assertIn('AgenticSecGateSource',{t['Key'] for t in resource['Tags']})
        self.assertNotIn('authorize-security-group-ingress',ops)
        self.assertEqual(len({x['NetworkInterfaces'][0]['SubnetId'] for x in launches}),2)
        self.assertTrue(all(x['InstanceInitiatedShutdownBehavior']=='terminate' and x['MinCount']==x['MaxCount']==1 for x in launches))

    def test_cleanup_tagset_interface_wait_and_termination(self):
        v='vpc-pilot'
        running={'InstanceId':'i-standby','VpcId':v,'State':{'Name':'running'},
                 'InstanceType':'t3.small','Tags':TAGS}
        vpcs=[{'VpcId':v,'Tags':TAGS}]
        calls=[]
        eni={'VpcId':v,'TagSet':TAGS}
        interface_reads=0
        def call(s,o,p=None):
            nonlocal interface_reads
            calls.append(o)
            if o=='get-caller-identity':return {'Arn':arn('cleanup')}
            if o=='describe-instances':return {'Reservations':[{'Instances':[running]}]}
            if o=='describe-vpcs':return {'Vpcs':vpcs}
            if o=='terminate-instances':
                self.assertEqual(p,{'InstanceIds':['i-standby']})
                running['State']['Name']='terminated'
                return {}
            if o=='describe-network-interfaces':
                interface_reads+=1
                return {'NetworkInterfaces':[eni] if interface_reads<=2 else []}
            if o=='delete-vpc':
                vpcs.clear()
                return {}
            return {dict(describe_subnets='Subnets',describe_volumes='Volumes',
                         describe_route_tables='RouteTables',describe_addresses='Addresses',
                         describe_security_groups='SecurityGroups',describe_internet_gateways='InternetGateways')[o.replace('-','_')]:[]}
        with patch('admin.aws_compute_smoke.time.sleep'):
            cleanup(call,lambda s,o,r,*a:call(s,o),ACCOUNT,RUN,ATTEMPT)
        self.assertIn('terminate-instances',calls)
        self.assertIn('delete-vpc',calls)
        self.assertGreaterEqual(interface_reads,3)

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

class PairSafetyTests(unittest.TestCase):
    def setUp(self):
        from admin.aws_compute_smoke import PAIR_SOURCE
        self.rows = [dict(InstanceId='i-'+role, InstanceType='t3.small', VpcId='vpc-pilot',
                          PrivateIpAddress='10.177.0.'+str(ip), State={'Name':'running'},
                          Tags=TAGS+[{'Key':'AgenticSecGateRole','Value':role},
                                     {'Key':'AgenticSecGateSource','Value':PAIR_SOURCE}])
                     for role,ip in [('primary',10),('standby',70)]]
        self.terminated = []

    def call(self, service, op, params=None):
        if op=='describe-instances':
            return {'Reservations':[{'Instances':self.rows}]}
        if op=='terminate-instances':
            self.terminated.extend(params['InstanceIds'])
            for h in self.rows:
                if h['InstanceId'] in self.terminated:
                    h['State']['Name']='terminated'
            return {}
        if op=='describe-instance-information':
            return {'InstanceInformationList':[{'InstanceId':'i-standby','PingStatus':'Online'}]}
        if op=='get-caller-identity':
            return {'Arn':arn('cleanup')}
        if op=='describe-vpcs':
            return {'Vpcs':[{'VpcId':'vpc-pilot','Tags':TAGS}]}
        if op=='delete-vpc':
            self.assertEqual(params,{'VpcId':'vpc-pilot'})
            return {}
        key={'describe-network-interfaces':'NetworkInterfaces','describe-volumes':'Volumes',
             'describe-route-tables':'RouteTables','describe-subnets':'Subnets',
             'describe-security-groups':'SecurityGroups','describe-internet-gateways':'InternetGateways'}[op]
        return {key:[]}

    def test_fence_only_primary(self):
        from admin.aws_compute_smoke import fence_primary
        fence_primary(self.call,self.rows[::-1])
        self.assertEqual(self.terminated,['i-primary'])

    def test_changed_target_blocks_termination(self):
        from admin.aws_compute_smoke import fence_primary
        expected=[dict(self.rows[0],InstanceId='i-other'),self.rows[1]]
        with self.assertRaises(ValueError):
            fence_primary(self.call,expected)
        self.assertEqual(self.terminated,[])

    def test_cleanup_after_first_launch_only(self):
        self.rows.pop()
        with patch('admin.aws_compute_smoke.inventory',side_effect=[
                {'status':'TAGGED_RESIDUE_FOUND'},{'status':'NO_TAGGED_RESIDUE_OBSERVED'}]):
            cleanup(self.call,None,ACCOUNT,RUN,ATTEMPT)
        self.assertEqual(self.terminated,['i-primary'])

    def test_refuse_late_or_repeated_run_before_writes(self):
        with patch('admin.aws_compute_smoke.evaluate'),patch('admin.aws_compute_smoke.inventory',
                return_value={'status':'NO_TAGGED_RESIDUE_OBSERVED'}):
            for attempt,now in [('2',NOW),('1',datetime(2026,12,31,21,30,tzinfo=timezone.utc))]:
                with self.assertRaises(ValueError):
                    provision(lambda *a:{'Arn':arn('provision')[:-1]+attempt},None,ACCOUNT,RUN,attempt,now,'ha')
