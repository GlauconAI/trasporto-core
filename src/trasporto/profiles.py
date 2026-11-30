"""Strict private deployment inputs. There is intentionally no default profile."""
import copy
from .integrity import SafeError,fields,identifier,relative,safe_path,overlaps,same_location

SUPPORTED_VERSION='2026.10.5'
POLICIES={'include','rebuild','reauth','external','exclude'}

def validate_profile(raw):
    if isinstance(raw,dict) and type(raw.get('schema')) is int and raw['schema']==2:
        from .capture import validate_capture_profile
        return validate_capture_profile(raw)
    fields(raw,('schema','machine_id','source','target','staging_root','resources'))
    if type(raw['schema']) is not int or raw['schema']!=1: raise SafeError('unsupported profile schema')
    identifier(raw['machine_id'])
    roots=[]
    side_roots={}
    for side in ('source','target'):
        item=raw[side]
        fields(item,('machine_id','state_root','workspace_root','openclaw_version'))
        identifier(item['machine_id'])
        if item['openclaw_version']!=SUPPORTED_VERSION: raise SafeError('unsupported or mismatched OpenClaw version')
        pair=[safe_path(item[key]) for key in ('state_root','workspace_root')]
        if same_location(pair[0],pair[1]): raise SafeError('state and workspace roots must differ')
        roots.extend(pair);side_roots[side]=pair
    if raw['source']['machine_id']==raw['target']['machine_id']:
        raise SafeError('source and target identities must differ')
    roots.append(safe_path(raw['staging_root']))
    if any(p==p.parent for p in roots): raise SafeError('filesystem root refused')
    # Source/target are disjoint local materialized snapshot namespaces.
    # Explicit within-side workspace nesting is allowed; resource ownership below is unique.
    if any(overlaps(a,b) for a in side_roots['source'] for b in side_roots['target']):
        raise SafeError('source and target materialized roots overlap')
    if any(overlaps(roots[-1],a) for a in roots[:-1]):raise SafeError('staging overlaps a live root')
    if not isinstance(raw['resources'],list) or not raw['resources']: raise SafeError('declared resources required')
    ids=set();paths=[]
    for item in raw['resources']:
        fields(item,('id','root','path','policy','required'))
        identifier(item['id']);relative(item['path'])
        if item['id'] in ids: raise SafeError('duplicate resource identifier')
        ids.add(item['id'])
        if not isinstance(item['root'],str) or not isinstance(item['policy'],str) or item['root'] not in ('state','workspace') or item['policy'] not in POLICIES or type(item['required']) is not bool:
            raise SafeError('invalid resource fields')
        for side in ('source','target'):
            current=safe_path(raw[side][item['root']+'_root'])/item['path']
            for kind,prior in paths:
                if kind==side and overlaps(prior,current):raise SafeError('overlapping resource declarations')
            paths.append((side,current))
    return copy.deepcopy(raw)

def discover_agents(config):
    """Read only declared ids from a supplied object; do not inspect auth bodies."""
    if not isinstance(config,dict): raise SafeError('config object required')
    agents=config.get('agents',{})
    if not isinstance(agents,dict) or not isinstance(agents.get('list',[]),list): raise SafeError('invalid agents declaration')
    if 'entries' in agents and 'list' in agents:raise SafeError('ambiguous agent declarations')
    if 'entries' in agents:
        entries=agents['entries']
        if not isinstance(entries,dict) or any(not isinstance(value,dict) for value in entries.values()):
            raise SafeError('invalid agent entries mapping')
        return sorted(identifier(key) for key in entries)
    result=[]
    for item in agents.get('list',[]):
        if not isinstance(item,dict): raise SafeError('invalid agent declaration')
        result.append(identifier(item.get('id')))
    if len(set(result))!=len(result): raise SafeError('duplicate agent identifier')
    return sorted(result)


def validate_legacy_profile(raw):
    """Keep old planning/command consumers schema1-only after additive dispatch."""
    if type(raw) is not dict or type(raw.get('schema')) is not int or raw['schema']!=1:raise SafeError('unsupported legacy profile schema')
    return validate_profile(raw)
