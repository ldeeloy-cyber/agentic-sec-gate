"""Bounded synthetic alert handoff across two disposable CI jobs."""
import hashlib
import json
from pathlib import Path
import re
from time import monotonic


def validate(rows):
    if not isinstance(rows,list) or not 3<=len(rows)<=32:
        raise ValueError('alert count')
    seen=set()
    for row in rows:
        if (set(row)!={'id','tenant','rule','outcome'} or
                row['tenant'] not in ('alpha','beta') or
                row['rule'] not in ('110101','110103','110105') or
                row['outcome']!=('STOPPED' if row['rule']=='110103' else 'DENY') or
                not re.fullmatch('[0-9a-f]{64}',row['id']) or row['id'] in seen):
            raise ValueError('invalid alert')
        seen.add(row['id'])
    pairs={(r['tenant'],r['rule']) for r in rows}
    if not {('alpha','110105'),('alpha','110103'),('beta','110101')}<=pairs or ('beta','110105') in pairs:
        raise ValueError('incomplete or crossed tenant set')


def export_alerts(alerts,expected):
    selected={}
    for rule,fields in alerts:
        if rule not in ('110101','110103','110105'):
            continue
        event=expected[fields['id']]
        if any(fields[k]!=event[k] for k in ('tenant','outcome','principal','exporter')):
            raise ValueError('manager mismatch')
        key=hashlib.sha256((event['tenant']+':'+rule+':'+event['id']).encode()).hexdigest()
        selected[key]=dict(id=key,tenant=event['tenant'],rule=rule,outcome=event['outcome'])
    rows=list(selected.values())
    validate(rows)
    with Path('pilot-alerts.json').open('x') as out:
        json.dump(rows,out,sort_keys=True)


def deliver_alerts(clients,expected_hash):
    path=Path('pilot-alerts.json')
    if path.is_symlink() or path.stat().st_size>16384:
        raise ValueError('invalid artifact')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=expected_hash:
        raise ValueError('unexpected manager digest')
    rows=json.loads(raw)
    validate(rows)
    for row in rows:
        client=clients[row['tenant']]
        other=clients['beta' if row['tenant']=='alpha' else 'alpha']
        receipt=client.deliver(row,monotonic()+20)
        if receipt!=client.deliver(row,monotonic()+20):
            raise ValueError('replay mismatch')
        code,_=other.request('GET','/'+client.index+'/_doc/'+row['id'],None,monotonic()+20,(403,))
        if code!=403:
            raise ValueError('cross tenant alert read')
    return len(rows)
