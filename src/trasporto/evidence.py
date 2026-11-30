"""Pure supplied-evidence checks. Content and producer names are not authentication."""
import datetime as dt
import re
from .integrity import SafeError, digest, identifier
from .authority import _bounded, _fields, _hash, _self_digest, _aware

LIMITS = dict(executed=False, runtime_observed=False, distributed_fence=False,
              production_authorization=False, production_adoption_ready=False)
KINDS = frozenset(('source-writers', 'target-writers', 'environment', 'prestage', 'hard-acceptance'))
BINDING = ('registry_id', 'operation', 'source', 'target', 'parent_generation',
           'target_generation', 'plan_digest', 'epoch', 'source_identity_digest',
           'host_identity_digest', 'predecessor_snapshot_digest', 'action_digest')

def integer(value, low=0, high=2**63-1):
    if type(value) is not int or not low <= value <= high:
        raise SafeError('bounded exact integer required')
    return value

def ids(values, maximum, *, empty=False):
    if type(values) is not list or not (0 if empty else 1) <= len(values) <= maximum:
        raise SafeError('bounded identifier list required')
    for value in values:
        if type(value) is not str: raise SafeError('exact identifier required')
        identifier(value)
    if len(set(values)) != len(values): raise SafeError('duplicate identifier refused')

def schema(value):
    if type(value) is not int or value != 2: raise SafeError('schema two required')

def timestamp(value):
    if (type(value) is not str or len(value)>32 or
            re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\+00:00', value) is None):
        raise SafeError('canonical UTC timestamp required')
    try: return _aware(dt.datetime.fromisoformat(value))
    except (ValueError, TypeError, OverflowError): raise SafeError('canonical UTC timestamp required') from None

def now_utc(now):
    try: return _aware(now).astimezone(dt.timezone.utc)
    except (ValueError, TypeError, OverflowError): raise SafeError('explicit aware time required') from None

def check_binding(binding):
    _fields(binding, BINDING)
    for key in ('registry_id', 'operation', 'source', 'target'):
        if type(binding[key]) is not str: raise SafeError('exact identifier required')
        identifier(binding[key])
    if binding['source']==binding['target']: raise SafeError('distinct evidence hosts required')
    integer(binding['epoch'], 1)
    for key in BINDING:
        if key not in ('registry_id', 'operation', 'source', 'target', 'epoch'): _hash(binding[key])

def check_requirements(req):
    _bounded(req)
    _fields(req, ('schema', 'writer_classes', 'target_class_counts', 'hard_checks', 'rules', 'requirements_digest'))
    schema(req['schema']); _self_digest(req, 'requirements_digest', req['requirements_digest'])
    ids(req['writer_classes'],64); ids(req['hard_checks'],256)
    counts=req['target_class_counts']; _fields(counts,req['writer_classes'])
    for value in counts.values(): integer(value,0,1000000)
    if not any(counts.values()): raise SafeError('nonzero target observation policy required')
    rules=req['rules']
    if type(rules) is not list or len(rules)>5: raise SafeError('bounded evidence rules required')
    found={}
    for rule in rules:
        _fields(rule,('kind','producers','max_age_seconds','min_observation_seconds'))
        kind=rule['kind']
        if type(kind) is not str or kind not in KINDS or kind in found: raise SafeError('invalid or duplicate evidence kind')
        ids(rule['producers'],64);integer(rule['max_age_seconds'],1,86400);integer(rule['min_observation_seconds'],0,86400)
        found[kind]=rule
    return found

def verify_evidence_set(evidence, requirements, *, binding, now):
    _bounded(evidence);_bounded(binding);now=now_utc(now);rules=check_requirements(requirements)
    if type(evidence) is not list or len(evidence)!=len(rules): raise SafeError('exact required evidence set needed')
    if binding is None:
        if evidence or rules: raise SafeError('evidence binding required')
    else: check_binding(binding)
    found=set(); intervals=[]
    for record in evidence:
        _fields(record,('schema','kind','producer','binding','host','physical_identity_digest',
                        'observed_from','observed_until','raw_result_digest','result','evidence_digest'))
        schema(record['schema']);kind=record['kind']
        if type(kind) is not str or kind not in rules or kind in found: raise SafeError('invalid or duplicate evidence kind')
        found.add(kind);rule=rules[kind]
        _self_digest(record,'evidence_digest',record['evidence_digest']);_hash(record['raw_result_digest'])
        check_binding(record['binding'])
        if record['binding']!=binding: raise SafeError('evidence binding mismatch')
        if type(record['producer']) is not str or record['producer'] not in rule['producers']: raise SafeError('evidence producer refused')
        source=kind=='source-writers'
        if (record['host']!=binding['source' if source else 'target'] or
                record['physical_identity_digest']!=binding['source_identity_digest' if source else 'host_identity_digest']):
            raise SafeError('evidence host or physical identity mismatch')
        start=timestamp(record['observed_from']);end=timestamp(record['observed_until'])
        if (not start<=end<=now or (now-end).total_seconds()>rule['max_age_seconds'] or
                (end-start).total_seconds()<rule['min_observation_seconds']):
            raise SafeError('evidence observation window refused')
        intervals.append((start,end))
        result=record['result']
        if kind in ('source-writers','target-writers'):
            _fields(result,('writer_count','classes'));count=integer(result['writer_count'],0,1)
            _fields(result['classes'],requirements['writer_classes'])
            for value in result['classes'].values():integer(value,0,1000000)
            expected={key:0 for key in requirements['writer_classes']} if source or count==0 else requirements['target_class_counts']
            if (source and count!=0) or result['classes']!=expected: raise SafeError('writer class observations refused')
        elif kind=='hard-acceptance':
            _fields(result,('checks',));_fields(result['checks'],requirements['hard_checks'])
            if any(value is not True for value in result['checks'].values()): raise SafeError('hard checks incomplete')
        else:
            key='environment_digest' if kind=='environment' else 'prestage_digest'
            _fields(result,(key,));_hash(result[key])
    if intervals:
        start=max(x[0] for x in intervals);end=min(x[1] for x in intervals)
        minimum=rules.get('hard-acceptance',{}).get('min_observation_seconds',0)
        if end<start or (end-start).total_seconds()<minimum: raise SafeError('common observation window refused')
    return {'schema':2,'evidence_valid':True,'evidence_set_digest':digest(sorted(evidence,key=lambda x:x['kind'])),
            'requirements_digest':requirements['requirements_digest'],'binding_digest':digest(binding),
            'kinds':sorted(found),**LIMITS}
