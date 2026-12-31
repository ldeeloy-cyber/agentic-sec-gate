"""Read-only go/no-go for the disposable two-node AWS pilot. No writes."""
from datetime import datetime, timezone
import json
import os
import subprocess
import sys

REGION = 'us-east-2'
AZS = ('us-east-2a', 'us-east-2b')
AMI = 'ami-0f96abf95aafa8434'
OWNER = '137112412989'
TYPES = {'t3.small': 2048, 'm7i-flex.large': 8192}
TAG = 'compute-20261229'
DEADLINE = datetime(2027, 1, 1, 3, tzinfo=timezone.utc)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def evaluate(call, expected_arn, now):
    require(now < DEADLINE, 'pilot window expired')
    identity = call('sts', 'get-caller-identity', 'us-east-1')
    require(identity['Arn'] == expected_arn, 'unexpected AWS role')
    plan = call('freetier', 'get-account-plan-state', 'us-east-1')
    credit = plan['accountPlanRemainingCredits']
    expires = datetime.fromisoformat(plan['accountPlanExpirationDate'].replace('Z', '+00:00'))
    require(plan['accountPlanType'] == 'FREE' and plan['accountPlanStatus'] == 'ACTIVE'
            and credit['unit'] == 'USD' and type(credit['amount']) in (int, float)
            and credit['amount'] >= 10 and expires > DEADLINE, 'free plan or credit gate failed')
    quota = call('service-quotas', 'get-service-quota', REGION,
                 '--service-code', 'ec2', '--quota-code', 'L-1216C47A')['Quota']['Value']
    require(type(quota) in (int, float) and quota >= 4, 'insufficient Standard on-demand vCPU quota')
    active = call('ec2', 'describe-instances', REGION, '--filters',
                  'Name=instance-state-name,Values=pending,running,stopping,shutting-down')
    require(not any(r['Instances'] for r in active['Reservations']), 'regional active instances: re-evaluate capacity')
    parameter = call('ssm', 'get-parameter', REGION, '--name',
                     '/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64')['Parameter']['Value']
    require(parameter == AMI, 'official AMI changed: review before use')
    images = call('ec2', 'describe-images', REGION, '--owners', 'amazon', '--image-ids', AMI)['Images']
    require(len(images) == 1, 'ambiguous AMI')
    i = images[0]
    require(i['ImageId'] == AMI and i['OwnerId'] == OWNER and i['State'] == 'available'
            and i['FreeTierEligible'] is True and i['Architecture'] == 'x86_64'
            and i['RootDeviceType'] == 'ebs' and i['RootDeviceName'] == '/dev/xvda', 'AMI gate failed')
    mappings = i['BlockDeviceMappings']
    require(len(mappings) == 1 and mappings[0]['DeviceName'] == '/dev/xvda'
            and mappings[0]['Ebs']['VolumeSize'] <= 16, 'unexpected AMI disk layout')
    shapes = call('ec2', 'describe-instance-types', REGION, '--instance-types', *TYPES)['InstanceTypes']
    require(len(shapes) == 2 and {s['InstanceType'] for s in shapes} == set(TYPES), 'instance shape mismatch')
    for s in shapes:
        require(s['FreeTierEligible'] is True and s['VCpuInfo']['DefaultVCpus'] == 2
                and s['MemoryInfo']['SizeInMiB'] == TYPES[s['InstanceType']]
                and 'x86_64' in s['ProcessorInfo']['SupportedArchitectures']
                and 'on-demand' in s['SupportedUsageClasses'], 'instance eligibility failed')
    zones = call('ec2', 'describe-availability-zones', REGION, '--filters',
                 'Name=state,Values=available', 'Name=zone-type,Values=availability-zone')['AvailabilityZones']
    available = {z['ZoneName'] for z in zones if z['RegionName'] == REGION and z['State'] == 'available'
                 and z['ZoneType'] == 'availability-zone'}
    offers = call('ec2', 'describe-instance-type-offerings', REGION, '--location-type', 'availability-zone',
                  '--filters', 'Name=instance-type,Values=t3.small,m7i-flex.large')['InstanceTypeOfferings']
    common = available.intersection(*(set(o['Location'] for o in offers if o['InstanceType'] == t) for t in TYPES))
    require(set(AZS) <= common, 'configured standard AZ pair unavailable')
    vpcs = call('ec2', 'describe-vpcs', REGION, '--filters', f'Name=tag:AgenticSecGatePilot,Values={TAG}')['Vpcs']
    require(not vpcs, 'existing pilot VPC: clean and investigate before launch')
    return {'status': 'READ_ONLY_PASSED', 'maximum_parallel_hosts': 2, 'required_vcpus': 4,
            'standard_vcpu_quota': quota, 'common_az_count': len(common), 'compute_launched': False}


def cli(service, operation, region, *args):
    # No credential acquisition, shell expansion, or write operations.
    cmd = ['aws', service, operation, '--region', region, '--output', 'json', '--no-cli-pager',
           '--no-cli-auto-prompt', '--cli-connect-timeout', '5', '--cli-read-timeout', '10', *args]
    if service == 'freetier':
        cmd += ['--endpoint-url', 'https://freetier.us-east-1.api.aws']
    env = {**os.environ, 'AWS_PAGER': '', 'AWS_MAX_ATTEMPTS': '1', 'AWS_EC2_METADATA_DISABLED': 'true'}
    r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, env=env)
    require(r.returncode == 0 and 0 < len(r.stdout) < 256 * 1024, 'AWS metadata API failed')
    return json.loads(r.stdout)


if __name__ == '__main__':
    try:
        account = os.environ['ACCOUNT']
        assert account.isascii() and account.isdigit() and len(account) == 12
        session = 'compute-' + os.environ['GITHUB_RUN_ID'] + '-' + os.environ['GITHUB_RUN_ATTEMPT']
        expected = f'arn:aws:sts::{account}:assumed-role/AgenticSecGateComputeProvision/{session}'
        print(json.dumps(evaluate(cli, expected, datetime.now(timezone.utc)), sort_keys=True))
    except Exception:
        print('Compute metadata preflight blocked. No deployment authorized.', file=sys.stderr)
        sys.exit(1)
