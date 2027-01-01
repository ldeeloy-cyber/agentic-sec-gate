"""Rebuild one HA replica after the same run observed fencing and a committed write."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat

from admin import aws_pg_pair as pg
from admin.aws_compute_lifecycle import SUNSET, TAG_KEY, launch_spec, tagged, verify_pair
from admin.aws_compute_preflight import AMI, AZS, TAG, require
from admin.pg_rejoin import rejoin


def checkpoint_path(run):
    require(run.isascii() and run.isdigit(), 'invalid run')
    return Path(os.environ['RUNNER_TEMP']) / ('ha-promoted-' + run + '.json')


def checkpoint(run, hosts, cas):
    a,b=[next(h for h in hosts if labels(h)['AgenticSecGateRole']==role)
         for role in ('primary','standby')]
    require(len(set(cas))==2, 'identity collision')
    data=dict(run=run,old=a['InstanceId'],writer=b['InstanceId'],subnet=a['SubnetId'],
              old_ip=a['PrivateIpAddress'],writer_ip=b['PrivateIpAddress'],vpc=b['VpcId'],
              group=b['SecurityGroups'][0]['GroupId'],expires=labels(b)[SUNSET],cas=list(cas))
    with os.fdopen(os.open(checkpoint_path(run),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as f:
        json.dump(data,f)


def read_plan(run):
    with os.fdopen(os.open(checkpoint_path(run),os.O_RDONLY|os.O_NOFOLLOW)) as f:
        info=os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and
                info.st_nlink==1 and not info.st_mode & 0o077 and info.st_size<=16384,'unsafe state')
        plan=json.load(f)
    require(plan['run']==run and plan['old']!=plan['writer'],'unexpected run binding')
    return plan


def labels(h):
    values={v['Key']:v['Value'] for v in h['Tags']}
    require(len(values)==len(h['Tags']) and values[TAG_KEY]==TAG,'tag mismatch')
    return values


def validate(plan,rows,source,with_new):
    current=[h for h in rows if h['State']['Name']!='terminated' or h['InstanceId']==plan['old']]
    by_id={h['InstanceId']:h for h in current}
    require(len(current)==len(by_id)==(3 if with_new else 2)
            and plan['old'] in by_id and plan['writer'] in by_id,'missing fence or extra host')
    old=by_id[plan['old']]
    require(old['State']['Name']=='terminated' and old['ClientToken']=='compute-pair-'+plan['run']+'-1-primary'
            and labels(old)['AgenticSecGateRole']=='primary','writer not fenced')
    live={}
    for host in current:
        if host==old:
            continue
        role=labels(host)['AgenticSecGateRole']
        writer=host['InstanceId']==plan['writer']
        require(role==('standby' if writer else 'ha-replacement') and host['State']['Name']=='running'
                and host['ClientToken']=='compute-pair-'+plan['run']+'-1-'+role
                and host['VpcId']==plan['vpc'] and host['InstanceType']=='t3.small'
                and host['ImageId']==AMI and host['MetadataOptions']['HttpTokens']=='required'
                and labels(host)['AgenticSecGateSource']==source and labels(host)[SUNSET]==plan['expires']
                and host['Placement']['AvailabilityZone']==AZS[int(writer)]
                and [g['GroupId'] for g in host['SecurityGroups']]==[plan['group']]
                and len(host['BlockDeviceMappings'])==1 and host['BlockDeviceMappings'][0]['Ebs']['DeleteOnTermination'],
                'unexpected live member')
        ip=pg.address(host['PrivateIpAddress'])
        require((ip==plan['writer_ip'] and host['SubnetId']!=plan['subnet']) if writer else
                (ip not in (plan['old_ip'],plan['writer_ip']) and host['SubnetId']==plan['subnet']),
                'unexpected address')
        live[role]=host
    return live


def replace(call,read,plan,rows,now,source,cutoff):
    validate(plan,rows,source,False)
    end=datetime.fromisoformat(plan['expires'])
    require(now+timedelta(minutes=15)<end<=min(cutoff,now+timedelta(minutes=35)), 'unsafe deadline')
    free=read('freetier','get-account-plan-state','us-east-1')
    balance=free['accountPlanRemainingCredits']
    require(free['accountPlanType']=='FREE' and free['accountPlanStatus']=='ACTIVE'
            and balance['unit']=='USD' and balance['amount']>=10,'credit constraint')
    res=call('ec2','describe-instances',{'Filters':[{'Name':'instance-state-name',
             'Values':['running','pending','stopping','shutting-down']}]})['Reservations']
    require([i['InstanceId'] for r in res for i in r['Instances']]==[plan['writer']],'unexpected regional host')
    sub=call('ec2','describe-subnets',{'SubnetIds':[plan['subnet']]})['Subnets']
    require(len(sub)==1 and tagged(sub[0]) and sub[0]['VpcId']==plan['vpc']
            and sub[0]['AvailabilityZone']==AZS[0] and sub[0]['CidrBlock']=='10.177.0.0/26','wrong fault domain')
    verify_pair(['ha-standby','ha-replacement'],previous_writer_terminated=True)
    spec=launch_spec('ha-replacement',plan['subnet'],plan['group'],now,end,
                     'compute-pair-'+plan['run']+'-1-ha-replacement')
    for resource in spec['TagSpecifications']:
        resource['Tags']=resource['Tags']+[{'Key':'AgenticSecGateSource','Value':source}]
    spec['NetworkInterfaces'][0]['PrivateIpAddress']='10.177.0.25' if plan['old_ip']!='10.177.0.25' else '10.177.0.26'
    launched=call('ec2','run-instances',spec)['Instances']
    require(len(launched)==1 and tagged(launched[0]) and
            launched[0]['InstanceId'] not in (plan['old'],plan['writer']),'unexpected replacement')
    print('FENCED_WRITER_REPLACEMENT_REQUESTED',flush=True)


def restore(call,plan,hosts,until,source,verify_timers):
    until(lambda: len([h for h in hosts(call) if h['State']['Name']=='running'])==2,
          'replacement not running',180)
    members=validate(plan,hosts(call),source,True)
    ids={h['PrivateIpAddress']:h['InstanceId'] for h in members.values()}
    ip=members['ha-replacement']['PrivateIpAddress']
    volumes=call('ec2','describe-volumes',{'Filters':[{'Name':'attachment.instance-id',
                                                         'Values':list(ids.values())}]})['Volumes']
    require(len(volumes)==2 and all(tagged(v) and v['Encrypted'] and v['VolumeType']=='gp3'
            and v['Size']==16 and len(v['Attachments'])==1 for v in volumes)
            and {v['Attachments'][0]['InstanceId'] for v in volumes}==set(ids.values()),'wrong replacement disks')
    enis=call('ec2','describe-network-interfaces',{'Filters':[{'Name':'group-id','Values':[plan['group']]}]})['NetworkInterfaces']
    require(len(enis)==2 and {e['PrivateIpAddress']:e['Attachment']['InstanceId'] for e in enis}==ids,
            'unexpected group membership')
    verify_timers(call,list(ids.values()))
    print('REPLACEMENT_TIMERS_VERIFIED',flush=True)
    def run(target,script,marker):
        if marker=='PUBLIC_CA=' and target==plan['writer_ip']:
            # The old sender /32 must be switched before restarting the writer.
            def changed():
                group=call('ec2','describe-security-groups',{'GroupIds':[plan['group']]})['SecurityGroups'][0]
                entries=group['IpPermissions']
                if not entries:
                    return False
                x=entries[0]
                require(tagged(group) and group['VpcId']==plan['vpc'] and len(entries)==1
                        and x['IpProtocol']=='tcp' and x['FromPort']==x['ToPort']==5432
                        and not any(x.get(k) for k in ('Ipv6Ranges','UserIdGroupPairs','PrefixListIds'))
                        and x['IpRanges'] in ([{'CidrIp':plan['writer_ip']+'/32'}],[{'CidrIp':ip+'/32'}]),
                        'unexpected peer scope')
                return x['IpRanges']==[{'CidrIp':ip+'/32'}]
            print('WAITING_FOR_REPLACEMENT_PRIVATE_RULE',flush=True)
            until(changed,'replacement private rule unavailable',300)
            print('REPLACEMENT_PRIVATE_RULE_VERIFIED',flush=True)
        result=pg.receive(call,until,ids[target],pg.send(call,ids[target],script),marker)
        require(marker in result,'missing rejoin evidence')
        return result
    rejoin(run,plan['writer_ip'],ip,plan['cas'])
    print('TWO_AZ_FRESH_REPLICA_SYNC_REMOTE_APPLY_102_READ_ONLY',flush=True)
