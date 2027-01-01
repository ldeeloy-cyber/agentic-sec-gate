"""Disposable two-AZ EC2 infrastructure smoke. Never production HA evidence."""
from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
import sys
import time
from admin.aws_compute_preflight import REGION, TAG, AZS, require, evaluate, cli as read_cli
from admin.aws_compute_lifecycle import inventory, tagged
from admin.aws_ha_pair import initial_pair
from admin.aws_private_pair import siem_pair, peer_rule

# Source of the IAM-bound pair builders, distinct from the workflow trigger SHA.
PAIR_SOURCE = '6d8be7c1637d9e7fdab5eb33535ccf2d8a331e60'
PROVISION_END = datetime(2026, 12, 31, 22, tzinfo=timezone.utc)
SIEM_PROVISION_END = datetime(2027, 1, 1, 1, 30, tzinfo=timezone.utc)
BUILDERS = {'ha': initial_pair, 'siem': siem_pair}

TAG_KEY='AgenticSecGatePilot'
VPC_CIDR='10.177.0.0/24'
SUBNETS=('10.177.0.0/26','10.177.0.64/26')
FILTER=[{'Name':'tag:'+TAG_KEY,'Values':[TAG]}]
ROLES={'provision':'Provision','operator':'Operator','cleanup':'Cleanup'}

def api(service,operation,params=None):
    cmd=['aws',service,operation,'--region',REGION,'--output','json','--no-cli-pager',
         '--no-cli-auto-prompt','--cli-connect-timeout','5','--cli-read-timeout','15',
         '--cli-binary-format','raw-in-base64-out']
    if params is not None: cmd+=['--cli-input-json',json.dumps(params,separators=(',',':'))]
    r=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,timeout=40,
        env={**os.environ,'AWS_PAGER':'','AWS_MAX_ATTEMPTS':'1','AWS_EC2_METADATA_DISABLED':'true'})
    require(r.returncode==0, 'AWS API failed: '+operation)
    return json.loads(r.stdout) if r.stdout.strip() else {}

def identity(call,phase,account,run,attempt):
    expected=f'arn:aws:sts::{account}:assumed-role/AgenticSecGateCompute{ROLES[phase]}/compute-{phase}-{run}-{attempt}'
    require(call('sts','get-caller-identity')['Arn']==expected,'wrong pilot identity')
    return expected

def tags(kind):
    return [{'ResourceType':kind,'Tags':[{'Key':TAG_KEY,'Value':TAG}]}]

def list_resources(call,op,key):
    rows=call('ec2',op,{'Filters':FILTER})[key]
    field = 'TagSet' if op == 'describe-network-interfaces' else 'Tags'
    require(type(rows) is list and all(tagged(r, field) for r in rows),'untagged resource')
    return rows

def hosts(call):
    rr=call('ec2','describe-instances',{'Filters':FILTER})['Reservations']
    hh=[h for r in rr for h in r['Instances']]
    require(len(hh)<=5 and all(tagged(h) for h in hh),'host inventory outside scope')
    return hh

def until(predicate,label,seconds=180):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if predicate(): return
        time.sleep(5)
    raise ValueError(label)

def provision(call,read,account,run,attempt,now,mode="ha"):
    expected=identity(call,'provision',account,run,attempt)
    evaluate(read,expected,now)
    # Empty tag inventory in all categories, not merely absence of VPC.
    require(inventory(read,expected)['status']=='NO_TAGGED_RESIDUE_OBSERVED','existing pilot residue')
    require(mode in BUILDERS and attempt == '1', 'invalid pair or rerun')
    cutoff = SIEM_PROVISION_END if mode == "siem" else PROVISION_END
    require(now + timedelta(minutes=40) <= cutoff, 'insufficient provision window')
    # This one short smoke is bounded by actual 15-minute session and job timeout.
    end=now+timedelta(minutes=35)
    # Only arm automatic teardown after checking that no prior pilot exists.
    if call is api:
        with open(os.environ['GITHUB_OUTPUT'],'a',encoding='utf-8') as output:
            output.write('cleanup_armed=true\n')
    v=call('ec2','create-vpc',{'CidrBlock':VPC_CIDR,'TagSpecifications':tags('vpc')})['Vpc']['VpcId']
    def vpc_ready():
        rows=call('ec2','describe-vpcs',{'VpcIds':[v]})['Vpcs']
        return len(rows)==1 and tagged(rows[0]) and rows[0]['State']=='available'
    until(vpc_ready,'VPC unavailable',60)
    call('ec2','modify-vpc-attribute',{'VpcId':v,'EnableDnsHostnames':{'Value':True}})
    ig=call('ec2','create-internet-gateway',{'TagSpecifications':tags('internet-gateway')})['InternetGateway']['InternetGatewayId']
    call('ec2','attach-internet-gateway',{'InternetGatewayId':ig,'VpcId':v})
    rt=call('ec2','create-route-table',{'VpcId':v,'TagSpecifications':tags('route-table')})['RouteTable']['RouteTableId']
    call('ec2','create-route',{'RouteTableId':rt,'DestinationCidrBlock':'0.0.0.0/0','GatewayId':ig})
    sg=call('ec2','create-security-group',{'GroupName':'agentic-disposable-smoke','Description':'No inbound access','VpcId':v,'TagSpecifications':tags('security-group')})['GroupId']
    ss=call('ec2','describe-security-groups',{'GroupIds':[sg]})['SecurityGroups']
    require(len(ss)==1 and tagged(ss[0]) and ss[0]['VpcId']==v and ss[0]['IpPermissions']==[],'unexpected inbound rule')
    # No authorize-ingress API is permitted. Public IPv4 is for egress to SSM only.
    subnets=[]
    for az,cidr in zip(AZS,SUBNETS):
        sub=call('ec2','create-subnet',{'VpcId':v,'CidrBlock':cidr,'AvailabilityZone':az,'TagSpecifications':tags('subnet')})['Subnet']['SubnetId']
        def subnet_ready():
            rows=call('ec2','describe-subnets',{'SubnetIds':[sub]})['Subnets']
            return len(rows)==1 and rows[0]['State']=='available' and tagged(rows[0])
        until(subnet_ready,'subnet unavailable',60)
        call('ec2','associate-route-table',{'RouteTableId':rt,'SubnetId':sub})
        subnets.append(sub)
    pair=BUILDERS[mode](*subnets,sg,now,end,f'compute-pair-{run}-{attempt}',PAIR_SOURCE)
    for spec in pair.values():
        rr=call('ec2','run-instances',spec)['Instances']
        require(len(rr)==1 and tagged(rr[0]),'unexpected launch response')
    print(json.dumps({'status':'TWO_HOSTS_REQUESTED','no_inbound':True,'expires':end.isoformat()}))

def operate(call,account,run,attempt,mode):
    require(mode in BUILDERS, 'invalid pair')
    shape,size=('t3.small',16) if mode=='ha' else ('m7i-flex.large',40)
    identity(call,'operator',account,run,attempt)
    def running():
        hh=[h for h in hosts(call) if h['State']['Name']!='terminated']
        return len(hh)==2 and all(h['State']['Name']=='running' and h['MetadataOptions']['HttpTokens']=='required' for h in hh)
    until(running,'two hosts not running',240)
    hh=[h for h in hosts(call) if h['State']['Name']=='running']
    ids=[h['InstanceId'] for h in hh]
    require(len(set(ids))==2 and {h['Placement']['AvailabilityZone'] for h in hh}==set(AZS) and len({h['VpcId'] for h in hh})==1,'fault domain mismatch')
    require(all(h['InstanceType']==shape and h.get('PublicIpAddress') for h in hh),'unexpected shape')
    for h in hh:
        require(len(h['SecurityGroups'])==1 and all(x['Ebs']['DeleteOnTermination'] for x in h['BlockDeviceMappings']),'unsafe disk or SG')
    sg=call('ec2','describe-security-groups',{'GroupIds':list({h['SecurityGroups'][0]['GroupId'] for h in hh})})['SecurityGroups']
    require(len(sg)==1 and tagged(sg[0]) and not sg[0]['IpPermissions'],'inbound security group rule')
    volumes=list_resources(call,'describe-volumes','Volumes')
    require(len(volumes)==2 and all(v['Encrypted'] and v['VolumeType']=='gp3' and v['Size']==size for v in volumes),'disk control mismatch')
    interfaces=call('ec2','describe-network-interfaces',{'Filters':[
        {'Name':'group-id','Values':[sg[0]['GroupId']]}]})['NetworkInterfaces']
    rule=peer_rule(mode,PAIR_SOURCE,hh,sg[0],interfaces)
    require({a['InstanceId'] for v in volumes for a in v['Attachments']}==set(ids)
            and all(len(v['Attachments'])==1 for v in volumes),'unexpected volume attachment')
    verify_timers(call,ids)
    print(json.dumps({'status':'TWO_AZ_SSM_TIMER_VERIFIED','pair':mode,'private_port_planned':rule['IpPermissions'][0]['FromPort'],'hosts':2,'encrypted_volumes':2,'no_inbound':True,'ha_or_siem_validated':False}))

    if mode=='ha':
        from admin.aws_pg_pair import exercise
        cas=exercise(call,until,hh,rule,fence_primary)
        if os.environ.get('RUN_REJOIN')=='true':
            from admin.aws_rejoin import checkpoint
            checkpoint(run,hh,cas)
    if mode=='siem':
        from admin.aws_siem_pair import exercise as test_siem
        test_siem(call,until,hh,rule)

def verify_timers(call,ids):
    def online():
        report=call('ssm','describe-instance-information',{'Filters':[{'Key':'InstanceIds','Values':ids}]})['InstanceInformationList']
        return {i['InstanceId'] for i in report if i['PingStatus']=='Online'}==set(ids)
    until(online,'SSM not online',360)
    command=call('ssm','send-command',{'InstanceIds':ids,'DocumentName':'AWS-RunShellScript',
        'Parameters':{'commands':['set -eu','systemctl is-active --quiet agentic-pilot-expire.timer',
        'systemctl is-enabled --quiet agentic-pilot-expire.timer',
        'systemctl cat agentic-pilot-expire.timer | grep -qx Persistent=true',
        'systemctl cat agentic-pilot-expire.service | grep -qx "ExecStart=/usr/bin/systemctl poweroff --no-block"',
        'echo TIMER_AND_SSM_OK'],'executionTimeout':['60']},'TimeoutSeconds':90})['Command']['CommandId']
    def verified():
        rows=call('ssm','list-command-invocations',{'CommandId':command,'Details':True})['CommandInvocations']
        if any(r['Status'] in ('Failed','Cancelled','TimedOut','Cancelling') for r in rows): raise ValueError('SSM check failed')
        return len(rows)==2 and {r['InstanceId'] for r in rows}==set(ids) and all(r['Status']=='Success' for r in rows)
    until(verified,'SSM timer verification incomplete',150)

def fence_primary(call,pair):
    # Only after both timers and the original placement have been verified.
    current=[h for h in hosts(call) if h['State']['Name']!='terminated']
    def binding(rows):
        result={}
        for h in rows:
            labels={x['Key']:x['Value'] for x in h['Tags']}
            require(len(labels)==len(h['Tags']) and labels.get(TAG_KEY)==TAG and
                    labels.get('AgenticSecGateSource')==PAIR_SOURCE and h['State']['Name']=='running'
                    and h['InstanceType']=='t3.small','invalid fencing target')
            result[labels['AgenticSecGateRole']]=(h['InstanceId'],h['VpcId'],h['PrivateIpAddress'])
        require(len(rows)==2 and set(result)=={'primary','standby'}
                and result['primary'][0]!=result['standby'][0]
                and result['primary'][1]==result['standby'][1],'unexpected pair')
        return result
    approved=binding(pair)
    require(binding(current)==approved,'pair changed before fencing')
    writer=approved['primary'][0]
    survivor=approved['standby'][0]
    start=time.monotonic()
    call('ec2','terminate-instances',{'InstanceIds':[writer]})
    def fenced():
        rows=call('ec2','describe-instances',{'InstanceIds':[writer,survivor]})['Reservations']
        states={h['InstanceId']:h['State']['Name'] for r in rows for h in r['Instances']}
        require(states.get(survivor)=='running','standby lost during fencing')
        return states.get(writer)=='terminated'
    until(fenced,'primary termination not confirmed',210)
    elapsed=round(time.monotonic()-start,3)
    report=call('ssm','describe-instance-information',{'Filters':[{'Key':'InstanceIds','Values':[survivor]}]})
    require(any(i['InstanceId']==survivor and i['PingStatus']=='Online'
                for i in report['InstanceInformationList']),'standby offline')
    print(json.dumps({'status':'EC2_PRIMARY_TERMINATED_STANDBY_ONLINE',
                      'termination_seconds':elapsed,'postgres_failover_verified':False}))

def cleanup(call,read,account,run,attempt):
    expected=identity(call,'cleanup',account,run,attempt)
    # Strict bounds/cross-VPC checks before deletion. Never target untagged resources.
    inventory(read,expected)
    vpcs=list_resources(call,'describe-vpcs','Vpcs')
    vh={v['VpcId'] for v in vpcs}
    require(len(vh)<=1,'unexpected VPC count')
    hh=hosts(call)
    live=[h for h in hh if h['State']['Name']!='terminated']
    require(all(h['VpcId'] in vh for h in live) and len(live)<=2,'unexpected host scope')
    if live:
        call('ec2','terminate-instances',{'InstanceIds':[h['InstanceId'] for h in live]})
        until(lambda:all(h['State']['Name']=='terminated' for h in hosts(call)),'termination not confirmed',300)
    until(lambda:not list_resources(call,'describe-network-interfaces','NetworkInterfaces'),'ENI deletion not confirmed',120)
    for v in list_resources(call,'describe-volumes','Volumes'):
        require(v['State']=='available' and not v['Attachments'],'attached volume')
        call('ec2','delete-volume',{'VolumeId':v['VolumeId']})
    # Delete verified empty pilot subnets before custom route tables.
    # EC2 removes their explicit associations as the subnets disappear.
    # Do not broaden IAM to work around DisassociateRouteTable denial.
    subnets=list_resources(call,'describe-subnets','Subnets')
    routes=list_resources(call,'describe-route-tables','RouteTables')
    require(all(s['VpcId'] in vh for s in subnets),'subnet outside pilot')
    subnet_ids={s['SubnetId'] for s in subnets}
    route_ids={r['RouteTableId'] for r in routes}
    for r in routes:
        require(r['VpcId'] in vh,'route outside pilot')
        require(not any(x.get('Origin')=='EnableVgwRoutePropagation' for x in r.get('Routes',[])),'dynamic route outside pilot')
        for a in r.get('Associations',[]):
            require(not a.get('Main',False) and a.get('SubnetId') in subnet_ids and not a.get('GatewayId'),
                    'nonpilot or main route association')
    for s in subnets:
        # Also check all ENIs on this subnet, not only tagged ones.
        interfaces=call('ec2','describe-network-interfaces',{'Filters':[{'Name':'subnet-id','Values':[s['SubnetId']]}]})['NetworkInterfaces']
        require(not interfaces,'subnet contains network interfaces')
        call('ec2','delete-subnet',{'SubnetId':s['SubnetId']})
    def routes_ready():
        current=list_resources(call,'describe-route-tables','RouteTables')
        require(all(r['VpcId'] in vh and r['RouteTableId'] in route_ids for r in current),'unexpected route table')
        return all(not r.get('Associations',[]) for r in current)
    until(routes_ready,'route associations remain after subnet deletion',120)
    for r in list_resources(call,'describe-route-tables','RouteTables'):
        require(r['VpcId'] in vh and r['RouteTableId'] in route_ids and not r.get('Associations',[]),'route outside verified scope')
        call('ec2','delete-route-table',{'RouteTableId':r['RouteTableId']})
    for s in list_resources(call,'describe-security-groups','SecurityGroups'):
        require(s['VpcId'] in vh and s['GroupName']!='default','security group outside pilot')
        call('ec2','delete-security-group',{'GroupId':s['GroupId']})
    for g in list_resources(call,'describe-internet-gateways','InternetGateways'):
        for a in g['Attachments']:
            require(a['VpcId'] in vh,'gateway outside pilot')
            call('ec2','detach-internet-gateway',{'InternetGatewayId':g['InternetGatewayId'],'VpcId':a['VpcId']})
        call('ec2','delete-internet-gateway',{'InternetGatewayId':g['InternetGatewayId']})
    for v in vpcs:
        call('ec2','delete-vpc',{'VpcId':v['VpcId']})
    until(lambda:inventory(read,expected)['status']=='NO_TAGGED_RESIDUE_OBSERVED','tagged residue remains',180)
    print(json.dumps({'status':'NO_TAGGED_RESIDUE_OBSERVED_AFTER_CLEANUP','deletion_attempted':True}))

if __name__=='__main__':
    try:
        phase=sys.argv[1]
        account=os.environ['ACCOUNT']; run=os.environ['GITHUB_RUN_ID']; attempt=os.environ['GITHUB_RUN_ATTEMPT']
        require(account.isascii() and account.isdigit() and len(account)==12 and run.isdigit() and attempt.isdigit(),'bad workflow identity')
        if phase=='provision':provision(api,read_cli,account,run,attempt,datetime.now(timezone.utc),os.environ['PAIR_MODE'])
        elif phase=='operator':operate(api,account,run,attempt,os.environ['PAIR_MODE'])
        elif phase in ('replace','restore'):
            from admin.aws_rejoin import read_plan, replace, restore
            require(attempt=='1' and os.environ['PAIR_MODE']=='ha' and os.environ['RUN_REJOIN']=='true','wrong phase')
            identity(api,'provision' if phase=='replace' else 'operator',account,run,attempt)
            plan=read_plan(run)
            if phase=='replace':
                replace(api,read_cli,plan,hosts(api),datetime.now(timezone.utc),PAIR_SOURCE,PROVISION_END)
            else:
                restore(api,plan,hosts,until,PAIR_SOURCE,verify_timers)
        elif phase=='cleanup':cleanup(api,read_cli,account,run,attempt)
        else:raise ValueError('unknown phase')
    except Exception as exc:
        # API wrapper emits only API operation and fixed reason; never dump AWS responses.
        print('Pilot stage failed closed: '+(str(exc) if type(exc) is ValueError else type(exc).__name__),file=sys.stderr)
        sys.exit(1)
