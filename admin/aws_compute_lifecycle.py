"""Bounded disposable-lab launch specifications and read-only cleanup inventory.

No provisioning API is called by this module. Inventory is an independent
precondition for the cleanup supervisor; it is not evidence of deletion.
"""
from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys
from admin.aws_compute_preflight import AMI, REGION, TAG, DEADLINE, cli, require

TAG_KEY = 'AgenticSecGatePilot'
PROFILE = 'AgenticSecGateComputeNode'
NODE_SHAPES = {'ha-primary': ('t3.small', 16), 'ha-standby': ('t3.small', 16),
               'ha-replacement': ('t3.small', 16), 'siem-manager': ('m7i-flex.large', 40),
               'siem-indexer': ('m7i-flex.large', 40)}
# 2h ceiling including installation; hard cutoff earlier than policy expiry.
MAX_RUNTIME = timedelta(hours=2)
LAST_END = DEADLINE - timedelta(minutes=30)
ID = re.compile(r'(?:subnet|sg)-[0-9a-f]{8,17}\Z')
SUNSET = 'AgenticSecGateExpiresUTC'

def utc(value):
    require(isinstance(value, datetime) and value.tzinfo is not None, 'aware UTC timestamp required')
    return value.astimezone(timezone.utc).replace(microsecond=0)

def timer_script(end):
    stamp = utc(end).strftime('%Y-%m-%d %H:%M:%S UTC')
    return f"""#!/bin/bash
set -euo pipefail
umask 077
cat > /etc/systemd/system/agentic-pilot-expire.service <<'EOF'
[Unit]
Description=Terminate disposable Agentic pilot at deadline
[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl poweroff --no-block
EOF
cat > /etc/systemd/system/agentic-pilot-expire.timer <<'EOF'
[Unit]
Description=Absolute deadline for disposable Agentic pilot
[Timer]
OnCalendar={stamp}
Persistent=true
AccuracySec=1s
Unit=agentic-pilot-expire.service
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now agentic-pilot-expire.timer
systemctl is-active --quiet agentic-pilot-expire.timer
if [ "$(date -u +%s)" -ge "$(date -u -d '{stamp}' +%s)" ]; then
  systemctl poweroff --no-block
  exit 1
fi
"""

def launch_spec(node, subnet, sg, now, end, token):
    """Return exact EC2 RunInstances parameters, never invoke AWS."""
    now, end = utc(now), utc(end)
    require(node in NODE_SHAPES, 'unknown node')
    require(subnet.startswith('subnet-') and ID.fullmatch(subnet), 'invalid subnet')
    require(sg.startswith('sg-') and ID.fullmatch(sg), 'invalid security group')
    require(re.fullmatch(r'[a-z0-9-]{16,64}', token), 'invalid idempotency token')
    require(now < end <= min(now + MAX_RUNTIME, LAST_END), 'invalid launch window')
    shape, size = NODE_SHAPES[node]
    tags = [{'Key': TAG_KEY, 'Value': TAG}, {'Key': 'AgenticSecGateRole', 'Value': node},
            {'Key': SUNSET, 'Value': end.isoformat()}]
    spec = {'ImageId': AMI, 'InstanceType': shape, 'MinCount': 1, 'MaxCount': 1,
            'ClientToken': token, 'IamInstanceProfile': {'Name': PROFILE},
            'InstanceInitiatedShutdownBehavior': 'terminate',
            'DisableApiTermination': False, 'DisableApiStop': False,
            'MetadataOptions': {'HttpTokens': 'required', 'HttpEndpoint': 'enabled',
                                'HttpPutResponseHopLimit': 1, 'InstanceMetadataTags': 'disabled'},
            'NetworkInterfaces': [{'DeviceIndex': 0, 'SubnetId': subnet, 'Groups': [sg],
                                   'AssociatePublicIpAddress': True, 'DeleteOnTermination': True}],
            'BlockDeviceMappings': [{'DeviceName': '/dev/xvda', 'Ebs': {'VolumeType': 'gp3',
                'VolumeSize': size, 'Encrypted': True, 'DeleteOnTermination': True,
                'Iops': 3000, 'Throughput': 125}}],
            'Monitoring': {'Enabled': False}, 'Placement': {'Tenancy': 'default'},
            'TagSpecifications': [{'ResourceType': resource, 'Tags': tags}
                                  for resource in ('instance', 'volume', 'network-interface')],
            'UserData': timer_script(end)}
    if shape.startswith('t3.'):
        spec['CreditSpecification'] = {'CpuCredits': 'standard'}
    return spec

def verify_pair(nodes, previous_writer_terminated=False):
    """Check batch size and role sequence; caller must independently observe termination."""
    require(type(nodes) is list and len(nodes) in (1, 2) and len(set(nodes)) == len(nodes), 'parallel quota exceeded or duplicate')
    require(all(n in NODE_SHAPES for n in nodes), 'unknown node')
    require(not (any(n.startswith('ha-') for n in nodes) and any(n.startswith('siem-') for n in nodes)), 'mixed phases')
    if 'ha-replacement' in nodes:
        require(previous_writer_terminated is True and 'ha-primary' not in nodes, 'old writer not fenced')
    return True

def tagged(resource, field='Tags'):
    # DescribeNetworkInterfaces uses TagSet, unlike other EC2 responses.
    tags = resource.get(field, [])
    if not isinstance(tags, list) or not all(isinstance(t, dict) for t in tags):
        return False
    matches = [t for t in tags if t.get('Key') == TAG_KEY]
    return len(matches) == 1 and matches[0].get('Value') == TAG

def inventory(call, expected_arn):
    """Redacted exact-tag inventory. A nonempty result is never cleanup success."""
    identity = call('sts', 'get-caller-identity', 'us-east-1')
    require(identity['Arn'] == expected_arn, 'unexpected cleanup identity')
    filt = ('--filters', f'Name=tag:{TAG_KEY},Values={TAG}')
    categories = {
        'vpcs': ('describe-vpcs', 'Vpcs', 1),
        'subnets': ('describe-subnets', 'Subnets', 2),
        'security_groups': ('describe-security-groups', 'SecurityGroups', 3),
        'routes': ('describe-route-tables', 'RouteTables', 2),
        'gateways': ('describe-internet-gateways', 'InternetGateways', 1),
        'volumes': ('describe-volumes', 'Volumes', 5),
        'interfaces': ('describe-network-interfaces', 'NetworkInterfaces', 5),
        'addresses': ('describe-addresses', 'Addresses', 0),
    }
    rows = {}
    for k, (op, key, limit) in categories.items():
        raw = call('ec2', op, REGION, *filt)[key]
        field = 'TagSet' if k == 'interfaces' else 'Tags'
        require(type(raw) is list and len(raw) <= limit and all(tagged(r, field) for r in raw), 'inventory outside authorized scope: '+k)
        rows[k] = raw
    instances = call('ec2', 'describe-instances', REGION, *filt)['Reservations']
    hosts = [i for r in instances for i in r['Instances']]
    require(len(hosts) <= 5 and all(tagged(i) for i in hosts), 'unexpected instance inventory')
    live = [i for i in hosts if i['State']['Name'] != 'terminated']
    require(len(live) <= 2, 'parallel host ceiling exceeded')
    require(all(i['InstanceType'] in {x[0] for x in NODE_SHAPES.values()} for i in hosts), 'unknown instance type')
    vpcs = {r['VpcId'] for r in rows['vpcs']}
    for row in rows['subnets'] + rows['security_groups'] + rows['routes'] + rows['interfaces'] + live:
        require(row.get('VpcId') in vpcs, 'tagged resource outside pilot VPC')
    for gateway in rows['gateways']:
        require(all(a['VpcId'] in vpcs for a in gateway['Attachments']), 'external gateway attachment')
    counts = {k: len(v) for k, v in rows.items()}
    counts['active_or_stopped_hosts'] = len(live)
    counts['terminated_hosts'] = len(hosts) - len(live)
    residue = any(n for k, n in counts.items() if k != 'terminated_hosts')
    return {'status': 'TAGGED_RESIDUE_FOUND' if residue else 'NO_TAGGED_RESIDUE_OBSERVED',
            'counts': counts, 'deletion_performed': False}

if __name__ == '__main__':
    try:
        account = os.environ['ACCOUNT']
        require(re.fullmatch(r'[0-9]{12}', account), 'account')
        session = 'compute-cleanup-' + os.environ['GITHUB_RUN_ID'] + '-' + os.environ['GITHUB_RUN_ATTEMPT']
        expected = f'arn:aws:sts::{account}:assumed-role/AgenticSecGateComputeCleanup/{session}'
        result = inventory(cli, expected)
        print(json.dumps(result, sort_keys=True))
        if result['status'] != 'NO_TAGGED_RESIDUE_OBSERVED':
            sys.exit(2)
    except Exception:
        print('Cleanup inventory blocked; no deletion performed.', file=sys.stderr)
        sys.exit(1)
