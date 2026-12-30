"""Build initial HA pair requests offline. No AWS calls or launch authority."""
import re

from admin.aws_compute_lifecycle import launch_spec, verify_pair
from admin.aws_compute_preflight import require


def initial_pair(primary_subnet, standby_subnet, security_group, now, end, run_token, source_commit):
    """Use the reviewed SHA and two AZ-specific subnets. Verify live placement separately."""
    require(type(source_commit) is str and re.fullmatch('[0-9a-f]{40}', source_commit)
            and source_commit != '0' * 40, 'expected a full source commit')
    require(type(run_token) is str and re.fullmatch('[a-z0-9-]{16,40}', run_token),
            'invalid pair token')
    require(primary_subnet != standby_subnet, 'distinct subnets required')
    roles = ('primary', 'standby')
    verify_pair(['ha-' + role for role in roles])
    pair = {}
    for role, subnet in zip(roles, (primary_subnet, standby_subnet)):
        spec = launch_spec('ha-' + role, subnet, security_group, now, end,
                           f'{run_token}-{role}')
        for resource in spec['TagSpecifications']:
            tags = {t['Key']: t['Value'] for t in resource['Tags']}
            require(tags.get('AgenticSecGateRole') == 'ha-' + role, 'unexpected base role')
            tags['AgenticSecGateRole'] = role
            tags['AgenticSecGateSource'] = source_commit
            resource['Tags'] = [{'Key': key, 'Value': value} for key, value in tags.items()]
        pair[role] = spec
    return pair
