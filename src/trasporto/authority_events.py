"""Pure schema-2 proposals. Named principals and hashes do not authenticate inputs."""
import copy
from . import authority as a
from .integrity import SafeError, canonical, digest, identifier
from .evidence import (LIMITS, integer, ids, schema, timestamp, now_utc,
                       check_requirements, verify_evidence_set)

REQUIRED = {'genesis':set(), 'freeze':{'environment','prestage'},
            'release':{'source-writers','target-writers'},
            'issue':{'source-writers','target-writers','environment','prestage'},
            'observe-activation':{'source-writers','target-writers'},
            'hard-accept':{'source-writers','target-writers','hard-acceptance'},
            'renew':{'source-writers','target-writers','environment','prestage'},
            'revoke':set(), 'fail':set()}
ACTION_FIELDS = {'genesis':('registry_id','initial_state'), 'freeze':('operation',),
                 'release':(), 'issue':('issued_at','expires_at'),
                 'observe-activation':(), 'hard-accept':(),
                 'renew':('issued_at','expires_at'),
                 'revoke':('permit_digest','reason'), 'fail':('reason',)}
AUTH_FIELDS = ('schema','authorization_id','principal','registry_id','operation','epoch',
               'predecessor_snapshot_digest','action_digest','evidence_set_digest','policy_digest',
               'issued_at','expires_at','authorization_digest')
EVENT_FIELDS = ('sequence','previous_hash','kind','action','authorization','policy','evidence','admitted_at','state','event_hash')
PROPOSAL_FIELDS = ('schema','predecessor','action','evidence','authorization','policy','admitted_at',
                   'event','registry','permit','proposal_digest',*LIMITS)
PERMIT_EXTRA = ('source_identity_digest','predecessor_snapshot_digest','action_digest','authorization_digest','evidence_set_digest')
HASH_BUDGET = 128*1024*1024

def _seal(value, field):
    value[field]=digest({k:v for k,v in value.items() if k!=field})
    return value

def _id(value):
    if type(value) is not str: raise SafeError('exact authority identifier required')
    identifier(value)

def permit_policy(policy):
    a._bounded(policy);a._fields(policy,('schema','max_lifetime_seconds','allowed_command_kinds'))
    schema(policy['schema']);integer(policy['max_lifetime_seconds'],1,86400);ids(policy['allowed_command_kinds'],256)

def _policy(policy, checkpoint):
    a._bounded(policy)
    a._fields(policy,('schema','trusted_checkpoint','authorized_principals','max_authorization_seconds',
                     'permit_policy','hard_window_seconds','evidence_requirements','policy_digest'))
    schema(policy['schema']);a._self_digest(policy,'policy_digest',policy['policy_digest'])
    ids(policy['authorized_principals'],64);integer(policy['max_authorization_seconds'],1,86400)
    integer(policy['hard_window_seconds'],1,86400);permit_policy(policy['permit_policy'])
    if canonical(policy['trusted_checkpoint'])!=canonical(checkpoint): raise SafeError('exact predecessor checkpoint required')
    a._fields(policy['evidence_requirements'],REQUIRED)
    for kind,required in REQUIRED.items():
        rules=check_requirements(policy['evidence_requirements'][kind])
        if set(rules)!=required: raise SafeError('mandatory action evidence policy required')
        if kind=='hard-accept' and rules['hard-acceptance']['min_observation_seconds']<policy['hard_window_seconds']:
            raise SafeError('hard observation window policy refused')

def _state(state):
    a._fields(state,a.STATE_FIELDS);integer(state['epoch'],1)
    projected=copy.deepcopy(state)
    if state['operation'] is not None:
        op=state['operation'];a._fields(op,(*a.OP_FIELDS,'source_identity_digest'));a._hash(op['source_identity_digest'])
        if op['parent_generation']==op['target_generation']: raise SafeError('distinct authority generations required')
        projected['operation'].pop('source_identity_digest')
    return a._state(projected)

def _action(action):
    a._bounded(action)
    if type(action) is not dict or type(action.get('kind')) is not str or action['kind'] not in REQUIRED:
        raise SafeError('unsupported authority action')
    kind=action['kind'];a._fields(action,('schema','kind',*ACTION_FIELDS[kind]));schema(action['schema'])
    if 'reason' in action:_id(action['reason'])
    if kind=='revoke':a._hash(action['permit_digest'])
    if kind in ('issue','renew'):timestamp(action['issued_at']);timestamp(action['expires_at'])
    return kind

def _window(permit, policy, now, *, expired=False):
    permit_policy(policy)
    issued=timestamp(permit['issued_at']);expires=timestamp(permit['expires_at'])
    if not 0<(expires-issued).total_seconds()<=policy['max_lifetime_seconds']:
        raise SafeError('explicit permit lifetime refused')
    if permit['command_kind'] not in policy['allowed_command_kinds']:raise SafeError('permit command kind refused')
    if not expired and not issued<=now<expires:raise SafeError('current permit time window refused')

def _reduce(registry_id, previous, context, action, evidence, authorization, policy, now, predecessor_digest, cp):
    kind=_action(action);_policy(policy,cp);now=now_utc(now)
    if previous is None:
        if kind!='genesis' or action['registry_id']!=registry_id:raise SafeError('genesis required')
        state=copy.deepcopy(action['initial_state']);_state(state)
        if state['phase']!='ACTIVE' or state['epoch']!=1 or state['operation'] is not None or state['active_permit_digest'] is not None:
            raise SafeError('invalid schema two genesis')
        op=None;epoch=1
    else:
        if kind=='genesis':raise SafeError('genesis cannot append')
        state=copy.deepcopy(previous);op=state['operation'];epoch=state['epoch']
        phase=state['phase']
        if kind=='freeze':
            if phase!='ACTIVE':raise SafeError('freeze requires active predecessor')
            op=copy.deepcopy(action['operation']);epoch=integer(epoch+1,1)
            roles={h['id']:h['role'] for h in state['hosts']}
            a._fields(op,(*a.OP_FIELDS,'source_identity_digest'))
            a._hash(op['source_identity_digest'])
            a._operation({k:v for k,v in op.items() if k!='source_identity_digest'},roles,'FREEZING')
            if (op['id'] in context['operation_ids'] or op['source']!=state['active_host'] or
                    op['parent_generation']!=state['active_generation'] or
                    roles.get(op['target']) not in ('PREPARED_OFFLINE','HIBERNATED_STANDBY','RELEASED','RECOVERY_TARGET')):
                raise SafeError('freeze operation predecessor mismatch')
            if previous['operation'] is not None and previous['operation']['target']==op['source'] and op['source_identity_digest']!=previous['operation']['host_identity_digest']:
                raise SafeError('source physical identity continuity mismatch')
            state.update(epoch=epoch,phase='FREEZING',operation=op,active_permit_digest=None)
            for host in state['hosts']:
                if host['id']==op['target']:host['role']='RECOVERY_TARGET'
        elif kind=='fail':
            if phase=='ROLLBACK_REQUIRED':raise SafeError('failure recovery unsupported')
            state['phase']='ROLLBACK_REQUIRED'
        elif kind=='revoke':
            if (phase not in ('PERMIT_ISSUED','VERIFYING','ACTIVE','ROLLBACK_REQUIRED') or op is None or
                    op['release_digest'] is None or state['active_permit_digest'] is None or
                    action['permit_digest']!=state['active_permit_digest']):
                raise SafeError('current permit required for revocation')
            state.update(phase='ROLLBACK_REQUIRED',active_permit_digest=None)
        elif kind=='renew':
            if phase not in ('PERMIT_ISSUED','VERIFYING','ACTIVE') or op is None or state['active_permit_digest'] is None:
                raise SafeError('permit renewal phase refused')
        else:
            routes={'release':('FREEZING','RELEASED'),'issue':('RELEASED','PERMIT_ISSUED'),
                    'observe-activation':('PERMIT_ISSUED','VERIFYING'),'hard-accept':('VERIFYING','ACTIVE')}
            before,after=routes[kind]
            if phase!=before:raise SafeError('authority action phase refused')
            state['phase']=after
            if kind=='release':
                state.update(active_host=None,active_generation=None)
                for host in state['hosts']:
                    if host['id']==op['source']:host['role']='RELEASED'
            if kind=='observe-activation':
                state.update(active_host=op['target'],active_generation=op['target_generation'])
                for host in state['hosts']:
                    if host['id']==op['target']:host['role']='ACTIVE_WRITER'
    # Action/evidence references are acyclic: evidence names action, authorization names both.
    req=policy['evidence_requirements'][kind]
    bound=None
    if req['rules']:
        bound={'registry_id':registry_id,'operation':op['id'],'source':op['source'],'target':op['target'],
               **{k:op[k] for k in ('parent_generation','target_generation','plan_digest','source_identity_digest','host_identity_digest')},
               'epoch':epoch,'predecessor_snapshot_digest':predecessor_digest,'action_digest':digest(action)}
    checked=verify_evidence_set(evidence,req,binding=bound,now=now)
    ed=checked['evidence_set_digest'];records={r['kind']:r for r in evidence}
    for k in ('environment','prestage'):
        if k in records and records[k]['result'][k+'_digest']!=op[k+'_digest']:raise SafeError('stage evidence binding mismatch')
    if 'target-writers' in records:
        expected=int(kind in ('observe-activation','hard-accept') or kind=='renew' and previous['phase']!='PERMIT_ISSUED')
        if records['target-writers']['result']['writer_count']!=expected:raise SafeError('target writer observation mismatch')
    if kind=='hard-accept':
        interval=min(timestamp(r['observed_until']) for r in evidence)-max(timestamp(r['observed_from']) for r in evidence)
        if interval.total_seconds()<policy['hard_window_seconds']:raise SafeError('common hard window incomplete')
    a._bounded(authorization);a._fields(authorization,AUTH_FIELDS);schema(authorization['schema'])
    a._self_digest(authorization,'authorization_digest',authorization['authorization_digest'])
    _id(authorization['authorization_id']);_id(authorization['principal']);integer(authorization['epoch'],1)
    expected={'registry_id':registry_id,'operation':op['id'] if op else None,'epoch':epoch,
              'predecessor_snapshot_digest':predecessor_digest,'action_digest':digest(action),
              'evidence_set_digest':ed,'policy_digest':policy['policy_digest']}
    if any(type(authorization[k]) is not type(v) or authorization[k]!=v for k,v in expected.items()):raise SafeError('scoped authorization binding mismatch')
    if authorization['principal'] not in policy['authorized_principals']:raise SafeError('authorization principal refused')
    issued=timestamp(authorization['issued_at']);expires=timestamp(authorization['expires_at'])
    if not issued<=now<expires or not 0<(expires-issued).total_seconds()<=policy['max_authorization_seconds']:
        raise SafeError('authorization window refused')
    permit=None
    if kind=='release':op['release_digest']=ed
    if kind in ('observe-activation','hard-accept'):
        if context['permit'] is None:raise SafeError('current raw permit required')
        _window(context['permit'],policy['permit_policy'],now)
    if kind in ('issue','renew'):
        if timestamp(action['issued_at'])!=now:raise SafeError('permit issuance must equal admission time')
        permit={'schema':2,'registry_id':registry_id,'operation':op['id'],'epoch':epoch,'host':op['target'],
                'generation':op['target_generation'],**{k:op[k] for k in a.PERMIT_BINDINGS},
                'source_identity_digest':op['source_identity_digest'],'predecessor_snapshot_digest':predecessor_digest,
                'action_digest':digest(action),'authorization_digest':authorization['authorization_digest'],
                'evidence_set_digest':ed,'issued_at':action['issued_at'],'expires_at':action['expires_at']}
        _seal(permit,'permit_digest');_window(permit,policy['permit_policy'],now)
        if kind=='renew':
            old=context['permit']
            if old is None or timestamp(permit['expires_at'])<=timestamp(old['expires_at']) or old['permit_digest']==permit['permit_digest']:
                raise SafeError('renewal must extend current permit')
        state['active_permit_digest']=permit['permit_digest']
    _state(state)
    return state,permit

def _event_hash(registry_id,event):
    return digest({'registry_id':registry_id,**{k:v for k,v in event.items() if k!='event_hash'}})

def registry_data(document, *, _budget=None):
    """Single bounded forward replay; no recursive full-prefix validation."""
    a._bounded(document);a._fields(document,('schema','registry_id','events','registry_digest'));schema(document['schema']);_id(document['registry_id'])
    a._self_digest(document,'registry_digest',document['registry_digest'])
    events=document['events']
    if type(events) is not list or not 1<=len(events)<=a.MAX_EVENTS:raise SafeError('authority event count refused')
    previous=None;prev_hash=a.ZERO_HASH;prev_digest=a.ZERO_HASH;cp=None;last_time=None
    budget=[0] if _budget is None else _budget
    context={'operation_ids':set(),'permit':None,'issued_permits':{}}
    for number,event in enumerate(events,1):
        a._fields(event,EVENT_FIELDS);integer(event['sequence'],1);a._hash(event['previous_hash']);a._hash(event['event_hash'])
        if event['sequence']!=number or event['previous_hash']!=prev_hash or event['event_hash']!=_event_hash(document['registry_id'],event):
            raise SafeError('schema two event chain mismatch')
        now=timestamp(event['admitted_at'])
        if last_time is not None and now<last_time:raise SafeError('admission time decreased')
        if event['kind']!=_action(event['action']):raise SafeError('event action kind mismatch')
        state,permit=_reduce(document['registry_id'],previous,context,event['action'],event['evidence'],event['authorization'],event['policy'],now,prev_digest,cp)
        if event['evidence']!=sorted(event['evidence'],key=lambda x:x['kind']) or canonical(state)!=canonical(event['state']):raise SafeError('event reduction mismatch')
        if event['kind']=='freeze':context['operation_ids'].add(state['operation']['id'])
        if permit is not None:
            context['permit']=permit
            context['issued_permits'][event['event_hash']]=permit
        if state['active_permit_digest'] is None:context['permit']=None
        prefix={'schema':2,'registry_id':document['registry_id'],'events':events[:number]}
        budget[0]+=len(canonical(prefix))
        if budget[0]>HASH_BUDGET:raise SafeError('authority prefix hash budget exceeded')
        prev_digest=digest(prefix);prev_hash=event['event_hash'];previous=state;last_time=now
        cp={'registry_id':document['registry_id'],'epoch':state['epoch'],'sequence':number,'head_hash':prev_hash,'snapshot_digest':prev_digest}
    return previous,_state(previous),context,cp

def propose_event(registry,action,*,evidence,authorization,policy,now):
    for raw in (registry,action,evidence,authorization,policy):a._bounded(raw)
    now=now_utc(now);kind=_action(action);budget=[0]
    if registry is None:
        if kind!='genesis':raise SafeError('genesis required for empty predecessor')
        registry_id=action['registry_id'];_id(registry_id);previous=None;cp=None;pred=a.ZERO_HASH
        context={'operation_ids':set(),'permit':None};events=[];prev_hash=a.ZERO_HASH
    else:
        previous,_,context,cp=registry_data(registry,_budget=budget);registry_id=registry['registry_id'];pred=registry['registry_digest']
        events=copy.deepcopy(registry['events']);prev_hash=events[-1]['event_hash']
        if timestamp(events[-1]['admitted_at'])>now:raise SafeError('admission time decreased')
    evidence=sorted(copy.deepcopy(evidence),key=lambda x:x['kind']) if type(evidence) is list and all(type(x) is dict and type(x.get('kind')) is str for x in evidence) else evidence
    state,permit=_reduce(registry_id,previous,context,action,evidence,authorization,policy,now,pred,cp)
    event={'sequence':len(events)+1,'previous_hash':prev_hash,'kind':kind,'action':copy.deepcopy(action),
           'authorization':copy.deepcopy(authorization),'policy':copy.deepcopy(policy),'evidence':evidence,
           'admitted_at':now.isoformat(),'state':state}
    event['event_hash']=_event_hash(registry_id,event);events.append(event)
    candidate=_seal({'schema':2,'registry_id':registry_id,'events':events},'registry_digest');registry_data(candidate,_budget=budget)
    proposal={'schema':2,'predecessor':copy.deepcopy(registry),'action':copy.deepcopy(action),'evidence':copy.deepcopy(evidence),
              'authorization':copy.deepcopy(authorization),'policy':copy.deepcopy(policy),'admitted_at':now.isoformat(),
              'event':event,'registry':candidate,'permit':permit,**LIMITS}
    _seal(proposal,'proposal_digest');a._bounded(proposal)
    return proposal

def verify_proposal(proposal,*,s07_context=None):
    if type(proposal) is dict and proposal.get('schema')=='trasporto-s07-fixture-hard-accept-proposal-v1':
        if s07_context is None:raise SafeError('raw-s07-context-required')
        return verify_s07_fixture_proposal(proposal,acceptance_context=s07_context,now=timestamp(proposal['legacy_proposal']['admitted_at']))
    a._bounded(proposal);a._fields(proposal,PROPOSAL_FIELDS);schema(proposal['schema'])
    expected=propose_event(proposal['predecessor'],proposal['action'],evidence=proposal['evidence'],
                           authorization=proposal['authorization'],policy=proposal['policy'],now=timestamp(proposal['admitted_at']))
    if canonical(expected)!=canonical(proposal):raise SafeError('raw proposal recomputation mismatch')
    return {'schema':2,'proposal_valid':True,'proposal_digest':proposal['proposal_digest'],
            'predecessor_snapshot_digest':proposal['predecessor']['registry_digest'] if proposal['predecessor'] else a.ZERO_HASH,
            'snapshot_digest':proposal['registry']['registry_digest'],**LIMITS}

def verify_permit_two(permit,*,registry,trusted_checkpoint,policy,now):
    state,_,context,_=registry_data(registry)
    if not a._checkpoint(registry,trusted_checkpoint):raise SafeError('exact current authority checkpoint required')
    if state['phase'] not in ('PERMIT_ISSUED','VERIFYING','ACTIVE') or state['operation'] is None or context['permit'] is None:
        raise SafeError('authority phase not eligible for permit')
    a._bounded(permit);a._fields(permit,(*a.PERMIT_FIELDS,*PERMIT_EXTRA));schema(permit['schema'])
    a._self_digest(permit,'permit_digest',permit['permit_digest'])
    if canonical(permit)!=canonical(context['permit']) or state['active_permit_digest']!=permit['permit_digest']:
        raise SafeError('raw permit is not current issued object')
    _window(permit,policy,now_utc(now))
    return {'permit_valid':True,'current_snapshot_trusted':True,'permit_digest':permit['permit_digest'],**LIMITS}


S07_FIXTURE_PROPOSAL_FIELDS=('schema','legacy_proposal','acceptance_policy','binding',
    'acceptance_report','proposal_digest',*LIMITS)


def propose_s07_fixture_hard_accept(registry,action,*,evidence,authorization,policy,
                                   acceptance_context,acceptance_policy,binding,now):
    """Versioned fixture envelope; raw S07 proofs are required, never aggregates.

    This envelope has explicit version dispatch. The fixture store persists the
    envelope as a bounded content-addressed object, referenced by its commit
    record, and requires constructor raw
    context again during commit/replay; legacy aggregates cannot become S07.
    """
    from .acceptance import PostActivationFixtureContext,evaluate_acceptance
    if type(acceptance_context) is not PostActivationFixtureContext or _action(action)!='hard-accept':
        raise SafeError('raw-s07-fixture-hard-accept-required')
    report=evaluate_acceptance(acceptance_context,acceptance_policy,binding=binding,now=now)
    if report['evidence_scope']!='fixture' or not report['hard_complete'] or report['blockers']:
        raise SafeError('s07-hard-window-incomplete')
    prior,_,_,cp=registry_data(registry);op=prior['operation']
    if op is None or cp!=acceptance_context.source.checkpoint:raise SafeError('s07-current-checkpoint-required')
    expected={'registry_id':registry['registry_id'],'operation':op['id'],'source':op['source'],'target':op['target'],
        **{k:op[k] for k in ('parent_generation','target_generation','plan_digest','source_identity_digest','host_identity_digest')},
        'epoch':prior['epoch'],'predecessor_snapshot_digest':registry['registry_digest'],'action_digest':digest(action)}
    if binding!=expected:raise SafeError('s07-action-binding-mismatch')
    # Existing authorization remains scoped to its exact legacy evidence set;
    # this outer envelope adds acceptance requirements, never removes any.
    legacy=propose_event(registry,action,evidence=evidence,authorization=authorization,policy=policy,now=now)
    result={'schema':'trasporto-s07-fixture-hard-accept-proposal-v1','legacy_proposal':legacy,
        'acceptance_policy':copy.deepcopy(acceptance_policy),'binding':copy.deepcopy(binding),
        'acceptance_report':report,**LIMITS}
    return _seal(result,'proposal_digest')


def verify_s07_fixture_proposal(proposal,*,acceptance_context,now):
    a._bounded(proposal);a._fields(proposal,S07_FIXTURE_PROPOSAL_FIELDS)
    if proposal['schema']!='trasporto-s07-fixture-hard-accept-proposal-v1':raise SafeError('s07-fixture-version-required')
    legacy=proposal['legacy_proposal']
    expected=propose_s07_fixture_hard_accept(legacy['predecessor'],legacy['action'],
        evidence=legacy['evidence'],authorization=legacy['authorization'],policy=legacy['policy'],
        acceptance_context=acceptance_context,acceptance_policy=proposal['acceptance_policy'],binding=proposal['binding'],now=now)
    if canonical(expected)!=canonical(proposal):raise SafeError('s07-raw-proposal-recomputation-refused')
    return {'schema':'trasporto-s07-fixture-proposal-check-v1','proposal_valid':True,
        'proposal_digest':proposal['proposal_digest'],'committable':True,
        'evidence_scope':'fixture','blockers':[],**LIMITS}
