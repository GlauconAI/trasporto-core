"""Pure bounded authority-document verification, never an issuer or launch guard.

A checkpoint MUST arrive through an independently trusted external control path.
Identical checkpoint bytes have indistinguishable provenance to this library.
An anchored prefix/successor proves lineage only, never trust in its suffix.
Every result is metadata: no execution, observed process custody, distributed
fence or production authorization is established, even on structural admission.
"""
import datetime as dt
import math
import re
from .integrity import SafeError,canonical,digest,identifier

MAX_DOCUMENT_BYTES=8*1024*1024
MAX_EVENTS=1024
MAX_HOSTS=256
MAX_ARGV=256
MAX_ARGV_BYTES=65536
MAX_DEPTH=32
MAX_NODES=100000
ZERO_HASH='0'*64
LIMITS={'executed':False,'runtime_observed':False,'distributed_fence':False,'production_authorization':False}
ROLES={'ACTIVE_WRITER','RECOVERY_TARGET','RELEASED','PREPARED_OFFLINE','HIBERNATED_STANDBY','RETIRED','UNKNOWN'}
PHASES={'ACTIVE','FREEZING','RELEASED','PERMIT_ISSUED','VERIFYING','ROLLBACK_REQUIRED'}
STATE_FIELDS=('epoch','phase','active_host','active_generation','active_permit_digest','hosts','operation','automatic_failover_allowed','automatic_rollback_allowed')
OP_FIELDS=('id','source','target','parent_generation','target_generation','plan_digest','release_digest','environment_digest','prestage_digest','host_identity_digest','executable','executable_digest','command_kind','argv_digest')
OP_DIGESTS=('parent_generation','target_generation','plan_digest','release_digest','environment_digest','prestage_digest','host_identity_digest','executable_digest','argv_digest')
PERMIT_BINDINGS=('plan_digest','release_digest','environment_digest','prestage_digest','host_identity_digest','executable','executable_digest','command_kind','argv_digest')
PERMIT_FIELDS=('schema','registry_id','operation','epoch','host','generation',*PERMIT_BINDINGS,'issued_at','expires_at','permit_digest')
CHECKPOINT_FIELDS=('registry_id','epoch','sequence','head_hash','snapshot_digest')
REQUEST_FIELDS=('registry_id','operation','generation','plan_digest','host','host_identity_digest','executable','executable_digest','command_kind','argv','gate')
GATE_FIELDS=('schema','registry_id','epoch','phase','operation','generation','permit_digest')
ROUTES={'ACTIVE':'FREEZING','FREEZING':'RELEASED','RELEASED':'PERMIT_ISSUED','PERMIT_ISSUED':'VERIFYING','VERIFYING':'ACTIVE'}


def _report(**values):
    return {**values,**LIMITS}


def _bounded(value):
    """Preflight JSON types/depth/size before canonical serialization or hashing.

    Limits apply to every public raw data argument. Exact builtins prevent
    user-defined container methods from becoming implicit I/O. No recursion.
    """
    stack=[(value,0)];nodes=0;size=0
    while stack:
        item,depth=stack.pop();nodes+=1
        if nodes>MAX_NODES or depth>MAX_DEPTH:raise SafeError('authority document complexity limit exceeded')
        kind=type(item)
        if kind is dict:
            if nodes+len(stack)+2*len(item)>MAX_NODES:raise SafeError('authority document complexity limit exceeded')
            for key,child in item.items():
                if type(key) is not str:raise SafeError('authority JSON string keys required')
                stack.append((key,depth+1));stack.append((child,depth+1))
        elif kind is list:
            if nodes+len(stack)+len(item)>MAX_NODES:raise SafeError('authority document complexity limit exceeded')
            stack.extend((child,depth+1) for child in item)
        elif kind is str:
            if len(item)>MAX_DOCUMENT_BYTES:raise SafeError('authority document size limit exceeded')
            try:size+=len(item.encode('utf-8'))
            except UnicodeError:raise SafeError('authority canonical JSON required') from None
        elif kind is int:
            if item.bit_length()>4096:raise SafeError('authority integer size limit exceeded')
        elif kind is float:
            if not math.isfinite(item):raise SafeError('authority canonical JSON required')
        elif kind not in (bool,type(None)):
            raise SafeError('authority canonical JSON required')
        if size>MAX_DOCUMENT_BYTES:raise SafeError('authority document size limit exceeded')
    if len(canonical(value))>MAX_DOCUMENT_BYTES:raise SafeError('authority document size limit exceeded')


def _fields(value,names):
    if type(value) is not dict or set(value)!=set(names):raise SafeError('invalid or unknown authority fields')


def _schema(value):
    if type(value) is not int or value!=1:raise SafeError('unsupported authority schema')


def _integer(value):
    if type(value) is not int or value<1:raise SafeError('positive exact authority integer required')


def _hash(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}',value) is None:raise SafeError('invalid authority digest')


def _path(value):
    # Lexical POSIX check only; never call filesystem-aware integrity.safe_path.
    if (type(value) is not str or not value.startswith('/') or len(value)>4096
            or '\\' in value or '\x00' in value or any(part in ('','.','..') for part in value.split('/')[1:])):
        raise SafeError('normalized absolute authority executable required')


def _self_digest(document,field,expected):
    _hash(expected)
    if type(document) is not dict or field not in document:raise SafeError('authority digest field required')
    _hash(document[field])
    actual=digest({key:value for key,value in document.items() if key!=field})
    if document[field]!=actual or actual!=expected:raise SafeError('authority document digest mismatch')


def verify_document_digest(document,*,digest_field,expected_digest):
    """Verify content integrity against a separately supplied digest, not identity.

    digest_field is explicit caller-owned schema configuration, not document data.
    """
    _bounded(document);identifier(digest_field)
    _self_digest(document,digest_field,expected_digest)
    return _report(integrity_valid=True,document_digest=expected_digest,current_snapshot_trusted=False)


def _operation(operation,hosts,phase):
    _fields(operation,OP_FIELDS)
    for key in ('id','source','target','command_kind'):identifier(operation[key])
    if operation['source']==operation['target'] or any(operation[k] not in hosts for k in ('source','target')):
        raise SafeError('invalid authority operation hosts')
    for key in OP_DIGESTS:
        if key=='release_digest' and operation[key] is None and phase=='FREEZING':continue
        _hash(operation[key])
    _path(operation['executable'])


def _state(state):
    _fields(state,STATE_FIELDS);_integer(state['epoch'])
    phase=state['phase']
    if type(phase) is not str or phase not in PHASES:raise SafeError('invalid authority phase')
    if state['automatic_failover_allowed'] is not False or state['automatic_rollback_allowed'] is not False:
        raise SafeError('automatic authority transitions unsupported')
    records=state['hosts']
    if type(records) is not list or not 1<=len(records)<=MAX_HOSTS:raise SafeError('authority host count limit exceeded')
    hosts={}
    for host in records:
        _fields(host,('id','role'));identifier(host['id'])
        if type(host['role']) is not str or host['role'] not in ROLES or host['id'] in hosts:
            raise SafeError('invalid or duplicate authority host role')
        hosts[host['id']]=host['role']
    writers=[name for name,role in hosts.items() if role=='ACTIVE_WRITER']
    if len(writers)>1:raise SafeError('multiple declared authority writers')
    if writers:
        if state['active_host']!=writers[0]:raise SafeError('authority active host mismatch')
        _hash(state['active_generation'])
    elif state['active_host'] is not None or state['active_generation'] is not None:
        raise SafeError('zero-writer authority declaration mismatch')
    if state['active_permit_digest'] is not None:_hash(state['active_permit_digest'])
    operation=state['operation']
    if operation is None:
        if phase not in ('ACTIVE','ROLLBACK_REQUIRED') or len(writers)!=1 or state['active_permit_digest'] is not None:
            raise SafeError('authority operation required for phase')
        return len(writers)
    # Failed FREEZING legitimately retains an incomplete release. Transition
    # validation below requires every failed state to preserve predecessor facts.
    _fields(operation,OP_FIELDS)
    op_phase='FREEZING' if phase=='ROLLBACK_REQUIRED' and operation.get('release_digest') is None else phase
    _operation(operation,hosts,op_phase)
    source=operation['source'];target=operation['target']
    if phase=='FREEZING':
        if (writers!=[source] or state['active_generation']!=operation['parent_generation']
                or state['active_permit_digest'] is not None or operation['release_digest'] is not None):
            raise SafeError('invalid freezing authority declaration')
    elif phase in ('RELEASED','PERMIT_ISSUED'):
        if writers or hosts[source]!='RELEASED' or hosts[target]!='RECOVERY_TARGET':
            raise SafeError('released authority requires zero declared writers')
        if (phase=='RELEASED')!=(state['active_permit_digest'] is None):raise SafeError('authority phase permit mismatch')
    elif phase in ('VERIFYING','ACTIVE'):
        if (writers!=[target] or hosts[source]!='RELEASED' or state['active_generation']!=operation['target_generation']
                or state['active_permit_digest'] is None):
            raise SafeError('target activation authority declaration mismatch')
    return len(writers)


def _transition(previous,current):
    before=previous['phase'];after=current['phase']
    if before=='ROLLBACK_REQUIRED':raise SafeError('authority recovery unsupported')
    if after=='ROLLBACK_REQUIRED':
        if {k:v for k,v in previous.items() if k!='phase'}!={k:v for k,v in current.items() if k!='phase'}:
            raise SafeError('failed authority state must preserve predecessor facts')
        return
    if ROUTES.get(before)!=after:raise SafeError('unsupported authority transition')
    if before=='ACTIVE':
        op=current['operation']
        if (current['epoch']!=previous['epoch']+1 or op['source']!=previous['active_host']
                or op['parent_generation']!=previous['active_generation']
                or (previous['operation'] is not None and op['id']==previous['operation']['id'])):
            raise SafeError('new freeze authority binding mismatch')
        return
    if current['epoch']!=previous['epoch']:raise SafeError('authority epoch changed within operation')
    left=previous['operation'];right=current['operation']
    if before=='FREEZING':
        if {k:v for k,v in left.items() if k!='release_digest'}!={k:v for k,v in right.items() if k!='release_digest'}:
            raise SafeError('authority operation binding changed')
    elif left!=right:raise SafeError('authority operation binding changed')
    if before in ('PERMIT_ISSUED','VERIFYING') and current['active_permit_digest']!=previous['active_permit_digest']:
        raise SafeError('authority permit renewal unsupported')


def _registry(document,*,_budget=None):
    if type(document) is dict and type(document.get('schema')) is int and document['schema']==2:
        from .authority_events import registry_data
        state,writers,_,_=registry_data(document,_budget=_budget)
        return state,writers
    _bounded(document);_fields(document,('schema','registry_id','events','registry_digest'));_schema(document['schema']);identifier(document['registry_id'])
    _self_digest(document,'registry_digest',document['registry_digest'])
    events=document['events']
    if type(events) is not list or not 1<=len(events)<=MAX_EVENTS:raise SafeError('authority event count limit exceeded')
    previous_hash=ZERO_HASH;previous=None;writers=0
    for number,event in enumerate(events,1):
        _fields(event,('sequence','previous_hash','state','event_hash'));_integer(event['sequence'])
        _hash(event['previous_hash']);_hash(event['event_hash'])
        if event['sequence']!=number or event['previous_hash']!=previous_hash:raise SafeError('authority chain linkage mismatch')
        if event['event_hash']!=digest({'registry_id':document['registry_id'],'sequence':number,'previous_hash':previous_hash,'state':event['state']}):
            raise SafeError('authority event digest mismatch')
        state=event['state'];writers=_state(state)
        if previous is None:
            if state['phase']!='ACTIVE' or state['operation'] is not None or state['active_permit_digest'] is not None or writers!=1:
                raise SafeError('invalid authority genesis')
        else:_transition(previous,state)
        previous=state;previous_hash=event['event_hash']
    return previous,writers


def _checkpoint(document,checkpoint):
    _bounded(checkpoint);_fields(checkpoint,CHECKPOINT_FIELDS);identifier(checkpoint['registry_id'])
    _integer(checkpoint['epoch']);_integer(checkpoint['sequence']);_hash(checkpoint['head_hash']);_hash(checkpoint['snapshot_digest'])
    sequence=checkpoint['sequence'];events=document['events']
    if checkpoint['registry_id']!=document['registry_id'] or sequence>len(events):raise SafeError('trusted authority checkpoint mismatch')
    event=events[sequence-1]
    if (checkpoint['head_hash']!=event['event_hash'] or checkpoint['epoch']!=event['state']['epoch']
            or checkpoint['snapshot_digest']!=digest({'schema':document['schema'],'registry_id':document['registry_id'],'events':events[:sequence]})):
        raise SafeError('trusted authority checkpoint mismatch')
    return sequence==len(events) and checkpoint['snapshot_digest']==document['registry_digest']


def verify_registry(document,*,trusted_checkpoint):
    """Validate full chain; prefix anchoring does not authenticate a new suffix."""
    state,writers=_registry(document);current=_checkpoint(document,trusted_checkpoint)
    extra={'production_adoption_ready':False} if document['schema']==2 else {}
    return _report(**extra,registry_valid=True,registry_id=document['registry_id'],epoch=state['epoch'],phase=state['phase'],
                   sequence=len(document['events']),snapshot_digest=document['registry_digest'],declared_writer_count=writers,
                   current_snapshot_trusted=current)


def verify_successor(previous,candidate,*,trusted_previous_digest):
    """Strict append-only lineage check. Never creates/promotes a checkpoint."""
    _hash(trusted_previous_digest);budget=[0];_registry(previous,_budget=budget);_registry(candidate,_budget=budget)
    if previous['schema']!=candidate['schema']:raise SafeError('authority successor schema mismatch')
    if previous['registry_digest']!=trusted_previous_digest:raise SafeError('trusted previous authority digest mismatch')
    count=len(previous['events'])
    if (previous['registry_id']!=candidate['registry_id'] or len(candidate['events'])<=count
            or previous['events']!=candidate['events'][:count]):raise SafeError('authority successor is not an exact append')
    extra={'production_adoption_ready':False} if previous['schema']==2 else {}
    return _report(**extra,lineage_valid=True,current_snapshot_trusted=False,appended_events=len(candidate['events'])-count)


def _policy(policy):
    _bounded(policy);_fields(policy,('schema','max_lifetime_seconds','allowed_command_kinds'));_schema(policy['schema'])
    maximum=policy['max_lifetime_seconds'];kinds=policy['allowed_command_kinds']
    if type(maximum) not in (int,float) or not 0<maximum<=86400 or not math.isfinite(maximum):
        raise SafeError('explicit finite authority lifetime policy required')
    if type(kinds) is not list or not 1<=len(kinds)<=MAX_ARGV:raise SafeError('explicit authority command allowlist required')
    for kind in kinds:identifier(kind)
    if len(set(kinds))!=len(kinds):raise SafeError('duplicate authority command kind')
    return maximum,kinds


def _aware(value):
    if type(value) is not dt.datetime or value.tzinfo is None or value.utcoffset() is None:
        raise SafeError('explicit timezone-aware authority time required')
    return value


def _stamp(value):
    if type(value) is not str or len(value)>128:raise SafeError('explicit timezone-aware permit timestamp required')
    try:return _aware(dt.datetime.fromisoformat(value))
    except (ValueError,TypeError,OverflowError):raise SafeError('explicit timezone-aware permit timestamp required') from None


def verify_permit(permit,*,registry,trusted_checkpoint,policy,now):
    """Revalidate RAW registry, exact-current checkpoint, permit and explicit time.

    No legacy time inference, issuer, revocation writer, or verified-summary API.
    """
    if type(registry) is dict and type(registry.get('schema')) is int and registry['schema']==2:
        from .authority_events import verify_permit_two
        return verify_permit_two(permit,registry=registry,trusted_checkpoint=trusted_checkpoint,policy=policy,now=now)
    summary=verify_registry(registry,trusted_checkpoint=trusted_checkpoint)
    if not summary['current_snapshot_trusted']:raise SafeError('exact current authority checkpoint required')
    state=registry['events'][-1]['state'];op=state['operation']
    if state['phase'] not in ('PERMIT_ISSUED','VERIFYING','ACTIVE') or op is None:raise SafeError('authority phase not eligible for permit')
    maximum,kinds=_policy(policy);_aware(now)
    _bounded(permit);_fields(permit,PERMIT_FIELDS);_schema(permit['schema'])
    _self_digest(permit,'permit_digest',permit['permit_digest'])
    for key in ('registry_id','operation','host','command_kind'):identifier(permit[key])
    _integer(permit['epoch']);_hash(permit['generation']);_path(permit['executable'])
    for key in PERMIT_BINDINGS:
        if key.endswith('_digest'):_hash(permit[key])
    expected={'registry_id':registry['registry_id'],'operation':op['id'],'epoch':state['epoch'],
              'host':op['target'],'generation':op['target_generation'],**{key:op[key] for key in PERMIT_BINDINGS}}
    if any(type(permit[key]) is not type(value) or permit[key]!=value for key,value in expected.items()):raise SafeError('authority permit binding mismatch')
    if state['active_permit_digest']!=permit['permit_digest']:raise SafeError('authority permit is not current')
    if permit['command_kind'] not in kinds:raise SafeError('authority command kind not allowed')
    issued=_stamp(permit['issued_at']);expires=_stamp(permit['expires_at'])
    try:
        if not issued<=now<expires or not 0<(expires-issued).total_seconds()<=maximum:
            raise SafeError('authority permit time window refused')
    except (ValueError,TypeError,OverflowError):raise SafeError('authority permit time window refused') from None
    return _report(permit_valid=True,current_snapshot_trusted=True,permit_digest=permit['permit_digest'])


def evaluate_launch(registry,permit,request,*,trusted_checkpoint,policy,now):
    """Structural admission metadata only; supplied observations remain external."""
    verify_permit(permit,registry=registry,trusted_checkpoint=trusted_checkpoint,policy=policy,now=now)
    return _evaluate_request(registry,permit,request)


def _evaluate_request(registry,permit,request):
    """Shared request/gate checks after version-specific raw permit checks."""
    _bounded(request);_fields(request,REQUEST_FIELDS)
    state=registry['events'][-1]['state'];op=state['operation']
    for key in REQUEST_FIELDS:
        if key in ('gate','argv'):continue
        if type(request[key]) is not type(permit[key]) or request[key]!=permit[key]:raise SafeError('authority launch request binding mismatch')
    _path(request['executable']);argv=request['argv']
    if type(argv) is not list or not 1<=len(argv)<=MAX_ARGV:raise SafeError('authority argv count limit exceeded')
    if any(type(arg) is not str or '\x00' in arg for arg in argv):raise SafeError('invalid authority argv')
    if sum(len(arg.encode('utf-8')) for arg in argv)>MAX_ARGV_BYTES:raise SafeError('authority argv byte limit exceeded')
    argv_hash=digest(argv)
    if argv[0]!=request['executable'] or argv_hash!=permit['argv_digest'] or argv_hash!=op['argv_digest']:
        raise SafeError('authority argv binding mismatch')
    gate=request['gate'];_fields(gate,GATE_FIELDS)
    if type(gate['schema']) is not int or gate['schema']!=registry['schema']:raise SafeError('authority gate schema mismatch')
    _integer(gate['epoch'])
    expected={'schema':registry['schema'],'registry_id':registry['registry_id'],'epoch':state['epoch'],'phase':state['phase'],
              'operation':op['id'],'generation':op['target_generation'],'permit_digest':state['active_permit_digest']}
    if any(type(gate[key]) is not type(value) or gate[key]!=value for key,value in expected.items()):raise SafeError('authority gate projection mismatch')
    extra={'production_adoption_ready':False} if registry['schema']==2 else {}
    return _report(**extra,structurally_admissible=True,current_snapshot_trusted=True,phase=state['phase'],declared_writer_count=sum(h['role']=='ACTIVE_WRITER' for h in state['hosts']))
