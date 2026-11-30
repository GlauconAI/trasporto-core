"""Immutable content-bound local planning documents; operator digest is required."""
import copy
import hmac
import re
from .integrity import SafeError,digest,fields,identifier,exclusive_json,relative
from .profiles import validate_legacy_profile as validate_profile
from .inventory import inventory

def make_plan(profile,operation):
    profile=validate_profile(profile);identifier(operation)
    resources=inventory(profile)
    body={'schema':1,'operation':operation,'profile':profile,'inventory':resources,
          'blockers':[x['id'] for x in resources if x['policy']=='blocker']}
    return dict(body,generation=digest(body))

def verify_plan(plan,trusted_digest):
    fields(plan,('schema','operation','profile','inventory','blockers','generation'))
    if not isinstance(trusted_digest,str) or not re.fullmatch('[0-9a-f]{64}',trusted_digest):
        raise SafeError('explicit trusted SHA-256 digest required')
    if not hmac.compare_digest(digest(plan),trusted_digest): raise SafeError('trusted plan digest mismatch')
    if type(plan['schema']) is not int or plan['schema']!=1: raise SafeError('unsupported plan schema')
    identifier(plan['operation']);validate_profile(plan['profile'])
    body={k:v for k,v in plan.items() if k!='generation'}
    if plan['generation']!=digest(body): raise SafeError('changed plan generation')
    if not isinstance(plan['inventory'],list) or not isinstance(plan['blockers'],list): raise SafeError('invalid plan coverage')
    for item in plan['inventory']:
        if not isinstance(item,dict):raise SafeError('invalid inventory record')
        identifier(item.get('id'))
    expected={x['id'] for x in plan['profile']['resources']}
    if len(plan['inventory'])!=len(expected) or {x.get('id') for x in plan['inventory'] if isinstance(x,dict)}!=expected:
        raise SafeError('incomplete plan coverage')
    declared={x['id']:x for x in plan['profile']['resources']}
    ids=[]
    for item in plan['inventory']:
        fields(item,('id','root','path','policy','required','entries','reason'))
        resource=declared.get(item['id'])
        if resource is None or any(type(item[k]) is not type(resource[k]) or item[k]!=resource[k] for k in ('root','path','required')):
            raise SafeError('inventory does not match declared resource')
        ids.append(item['id'])
        original=resource['policy']
        allowed=({'include','blocker'} if resource['required'] else {'include','exclude'}) if original=='include' else ({'blocker'} if resource['required'] and original in ('external','exclude') else {original})
        if not isinstance(item['policy'],str) or item['policy'] not in allowed:raise SafeError('invalid resource policy transition')
        if not isinstance(item['entries'],list):raise SafeError('invalid inventory entries')
        if item['policy']=='blocker' or (original=='include' and item['policy']=='exclude'):
            if not isinstance(item['reason'],str) or not item['reason']:raise SafeError('missing resource disposition reason')
        elif item['reason'] is not None:raise SafeError('unexpected resource disposition reason')
        if original!='include' and item['entries']:raise SafeError('untransported resource contains inventory entries')
        seen=set();base=relative(item['path'])
        for entry in item['entries']:
            fields(entry,('path','kind','size'))
            path=relative(entry['path'])
            if path!=base and base not in path.parents:raise SafeError('inventory entry outside declared resource')
            if entry['path'] in seen:raise SafeError('duplicate inventory entry')
            seen.add(entry['path'])
            if entry['kind'] not in ('file','directory') or type(entry['size']) is not int or entry['size']<0 or (entry['kind']=='directory' and entry['size']!=0):
                raise SafeError('invalid inventory metadata')
        if item['policy']=='include' and not item['entries']:raise SafeError('empty included inventory')
    if ids!=sorted(ids) or plan['blockers']!=[x['id'] for x in plan['inventory'] if x['policy']=='blocker']:
        raise SafeError('inconsistent inventory coverage or blockers')
    return copy.deepcopy(plan)

def write_plan(path,plan):
    verify_plan(plan,digest(plan));exclusive_json(path,plan)
