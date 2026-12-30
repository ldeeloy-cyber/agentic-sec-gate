"""Offline pair preparation. Apply peer rules separately after live inventory validation."""
import ipaddress
import re

from admin.aws_compute_lifecycle import TAG, TAG_KEY, launch_spec, verify_pair
from admin.aws_compute_preflight import require

PHASES = {'ha': ('primary', 'standby', 5432),
          'siem': ('siem-indexer', 'siem-manager', 9200)}


def siem_pair(manager_subnet, indexer_subnet, security_group, now, end, run_token, source_commit):
    require(type(source_commit) is str and re.fullmatch('[0-9a-f]{40}', source_commit)
            and source_commit != '0' * 40, 'invalid commit')
    require(type(run_token) is str and re.fullmatch('[a-z0-9-]{16,40}', run_token),
            'invalid token')
    require(manager_subnet != indexer_subnet, 'distinct subnets required')
    roles = ['siem-manager', 'siem-indexer']
    verify_pair(roles)
    pair = {}
    for role, subnet in zip(roles, (manager_subnet, indexer_subnet)):
        spec = launch_spec(role, subnet, security_group, now, end, run_token + '-' + role)
        for resource in spec['TagSpecifications']:
            resource['Tags'] = resource['Tags'] + [{'Key': 'AgenticSecGateSource', 'Value': source_commit}]
        pair[role] = spec
    return pair


def peer_rule(phase, source_commit, hosts, group, interfaces):
    """Use unfiltered group ENIs and the two live hosts. No ingress API calls."""
    require(phase in PHASES and len(hosts) == len(interfaces) == 2, 'unexpected phase or members')
    require(type(source_commit) is str and re.fullmatch('[0-9a-f]{40}', source_commit)
            and source_commit != '0' * 40, 'invalid commit')
    target, sender, port = PHASES[phase]
    sg = group['GroupId']
    require(re.fullmatch('sg-[a-f0-9]{17}', sg) and not group['IpPermissions']
            and group['GroupName'] != 'default' and group['Tags'] == [{'Key': TAG_KEY, 'Value': TAG}],
            'unexpected group')
    members = {}
    for host in hosts:
        tags = {x['Key']: x['Value'] for x in host['Tags']}
        role = tags['AgenticSecGateRole']
        require(len(tags) == len(host['Tags']) and tags[TAG_KEY] == TAG
                and tags['AgenticSecGateSource'] == source_commit and role in (target, sender)
                and role not in members and host['State']['Name'] == 'running'
                and host['VpcId'] == group['VpcId'] and host['MetadataOptions']['HttpTokens'] == 'required'
                and [g['GroupId'] for g in host['SecurityGroups']] == [sg], 'unexpected host')
        ip = ipaddress.IPv4Address(host['PrivateIpAddress'])
        require(ip in ipaddress.ip_network('10.177.0.0/25'), 'outside pilot subnets')
        members[role] = str(ip)
    require(len(set(members.values())) == 2 and len({h['SubnetId'] for h in hosts}) == 2
            and {h['Placement']['AvailabilityZone'] for h in hosts} == {'us-east-2a', 'us-east-2b'}
            and len({h['InstanceId'] for h in hosts}) == 2, 'placement mismatch')
    require(all(e['VpcId'] == group['VpcId'] and [g['GroupId'] for g in e['Groups']] == [sg]
                for e in interfaces) and
            {(e['Attachment']['InstanceId'], e['PrivateIpAddress']) for e in interfaces}
            == {(h['InstanceId'], h['PrivateIpAddress']) for h in hosts}, 'unexpected ENI')
    return {'GroupId': sg, 'IpPermissions': [{'IpProtocol': 'tcp', 'FromPort': port,
            'ToPort': port, 'IpRanges': [{'CidrIp': members[sender] + '/32'}]}]}
