"""Pure request-bound guard planning. Supplied bytes never prove authentication."""
import copy
import re
from . import authority as a
from .integrity import SafeError,canonical,digest,identifier
from . import evidence as e

LIMITS={**e.LIMITS,'authenticated_transport':False,'operational_admission':False}
PLAN_FIELDS=('schema','kind','inputs','capabilities','policy','wrapper_argv','operator_plan_digest',*LIMITS)
INPUT_FIELDS=('launch_request','expected_checkpoint','permit_digest','authorization_digest','package','tools','identity','service')
CAP_FIELDS=('platform','official_version','help_digest','service_prefix_argv','required_tool_ids','guard_tool_id',
            'runtime_tool_id','application_tool_id','validator_tool_id','lifecycle_execution')
POLICY_FIELDS=('authority_peer','store_identity_digest','capabilities_digest','max_request_seconds',
               'max_control_age_seconds','max_probe_age_seconds','clock_skew_seconds','evidence_requirements','policy_digest')
REQUEST_FIELDS=('challenge','operation_id','target_identity_digest','operator_plan_digest','requested_at','expires_at','request_digest')
CONTROL_FIELDS=('challenge','operation_id','target_identity_digest','checkpoint','observed_at','expires_at','authority_peer','transport_receipt_digest')

def _raw(value,maximum=a.MAX_DOCUMENT_BYTES):
    a._bounded(value)
    stack=[value]
    while stack:
        item=stack.pop()
        if type(item) is float:raise SafeError('guard exact JSON types required')
        if type(item) is dict:stack.extend(item.values())
        elif type(item) is list:stack.extend(item)
    if len(canonical(value))>maximum:raise SafeError('guard document bound exceeded')

def _object(value,schema,fields,maximum=65536):
    _raw(value,maximum);a._fields(value,('schema',*fields))
    if type(value['schema']) is not str or value['schema']!=schema:raise SafeError('guard schema refused')

def _id(value):
    if type(value) is not str:raise SafeError('guard exact identifier required')
    identifier(value)

def _seal(value,field):
    value[field]=digest(value);_raw(value);return value

def _argv(value,*,empty=False):
    if type(value) is not list or not (0 if empty else 1)<=len(value)<=a.MAX_ARGV:raise SafeError('guard argv count refused')
    if any(type(x) is not str or '\x00' in x for x in value):raise SafeError('guard argv refused')
    if sum(len(x.encode('utf-8')) for x in value)>a.MAX_ARGV_BYTES:raise SafeError('guard argv bytes refused')

def _checkpoint(value):
    a._fields(value,a.CHECKPOINT_FIELDS);_id(value['registry_id'])
    e.integer(value['epoch'],1);e.integer(value['sequence'],1,a.MAX_EVENTS)
    for k in ('head_hash','snapshot_digest'):a._hash(value[k])

def _identity(value):
    _object(value,'trasporto-darwin-identity-v1',('platform_uuid_digest','home_digest','system_paths_digest','identity_digest'))
    for k in ('platform_uuid_digest','home_digest','system_paths_digest','identity_digest'):a._hash(value[k])
    a._self_digest(value,'identity_digest',value['identity_digest'])

def _package(value):
    _object(value,'trasporto-package-v1',('distribution','version','artifact_sha256'))
    if value['distribution']!='trasporto-core' or type(value['version']) is not str or len(value['version'])>64 or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:a[0-9]+)?',value['version']) is None:
        raise SafeError('guard package refused')
    a._hash(value['artifact_sha256'])

def _tools(value):
    if type(value) is not list or not 1<=len(value)<=16:raise SafeError('guard tools bound refused')
    found={};paths=set()
    for tool in value:
        a._fields(tool,('id','path','sha256'));_id(tool['id']);a._path(tool['path']);a._hash(tool['sha256'])
        if tool['id'] in found or tool['path'] in paths:raise SafeError('duplicate guard tool refused')
        found[tool['id']]=tool;paths.add(tool['path'])
    return found

def _service(value):
    _object(value,'trasporto-service-binding-v1',('program_arguments','working_directory','environment_digest'))
    _argv(value['program_arguments']);a._path(value['working_directory']);a._hash(value['environment_digest'])

def _version(value):
    if type(value) is not str or not 1<=len(value)<=64 or any(not 32<=ord(x)<=126 for x in value):raise SafeError('guard exact version refused')

def _caps(value):
    _object(value,'trasporto-guard-capabilities-v1',CAP_FIELDS)
    if value['platform']!='darwin' or value['lifecycle_execution'] is not False:raise SafeError('guard capability refused')
    _version(value['official_version']);a._hash(value['help_digest']);_argv(value['service_prefix_argv'],empty=True)
    e.ids(value['required_tool_ids'],16)
    roles=[value[k] for k in ('guard_tool_id','runtime_tool_id','application_tool_id','validator_tool_id')]
    for role in roles:_id(role)
    if len(set(roles))!=4 or not set(roles)<=set(value['required_tool_ids']):raise SafeError('guard role mapping refused')

def _policy(value):
    _object(value,'trasporto-guard-policy-v1',POLICY_FIELDS);_id(value['authority_peer'])
    for k in ('store_identity_digest','capabilities_digest','policy_digest'):a._hash(value[k])
    a._self_digest(value,'policy_digest',value['policy_digest'])
    for k in ('max_request_seconds','max_control_age_seconds','max_probe_age_seconds'):e.integer(value[k],1,300)
    e.integer(value['clock_skew_seconds'],0,0)
    rules=e.check_requirements(value['evidence_requirements'])
    if set(rules)!={'source-writers','target-writers'}:raise SafeError('guard writer requirements refused')

def _inputs(value):
    _object(value,'trasporto-guard-inputs-v1',INPUT_FIELDS,a.MAX_DOCUMENT_BYTES)
    launch=value['launch_request'];a._fields(launch,a.REQUEST_FIELDS)
    for k in ('registry_id','operation','host','command_kind'):_id(launch[k])
    for k in ('generation','plan_digest','host_identity_digest','executable_digest'):a._hash(launch[k])
    a._path(launch['executable']);_argv(launch['argv'])
    gate=launch['gate'];a._fields(gate,a.GATE_FIELDS);e.schema(gate['schema']);e.integer(gate['epoch'],1)
    if type(gate['phase']) is not str or gate['phase'] not in a.PHASES:raise SafeError('guard phase refused')
    expected={'registry_id':launch['registry_id'],'operation':launch['operation'],'generation':launch['generation'],
              'permit_digest':value['permit_digest']}
    if any(type(gate[k]) is not type(v) or gate[k]!=v for k,v in expected.items()):raise SafeError('guard gate binding refused')
    for k in ('permit_digest','authorization_digest'):a._hash(value[k])
    _checkpoint(value['expected_checkpoint']);_identity(value['identity']);_package(value['package']);_service(value['service'])
    tools=_tools(value['tools'])
    if (value['identity']['identity_digest']!=launch['host_identity_digest'] or
        value['expected_checkpoint']['registry_id']!=launch['registry_id'] or value['expected_checkpoint']['epoch']!=gate['epoch']):
        raise SafeError('guard input binding refused')
    return tools

def make_operator_plan(inputs,*,capabilities,policy):
    tools=_inputs(inputs);_caps(capabilities);_policy(policy)
    if digest(capabilities)!=policy['capabilities_digest'] or set(tools)!=set(capabilities['required_tool_ids']):raise SafeError('guard capability binding refused')
    prefix=capabilities['service_prefix_argv'];paths={t['path'] for t in tools.values()}
    if prefix:
        a._path(prefix[0])
        for arg in prefix:
            if arg.startswith('/'):
                a._path(arg)
                if arg not in paths:raise SafeError('unhashed guard loader path refused')
    launch=inputs['launch_request'];runtime=tools[capabilities['runtime_tool_id']];app=tools[capabilities['application_tool_id']]
    if (launch['executable']!=runtime['path'] or launch['executable_digest']!=runtime['sha256'] or
        len(launch['argv'])<2 or launch['argv'][:2]!=[runtime['path'],app['path']]):raise SafeError('guard runtime binding refused')
    wrapper=[tools[capabilities['guard_tool_id']]['path'],*launch['argv']];_argv(wrapper)
    if inputs['service']['program_arguments']!=capabilities['service_prefix_argv']+wrapper:raise SafeError('guard service binding refused')
    return _seal({'schema':'trasporto-operator-plan-v1','kind':'guard-shadow','inputs':copy.deepcopy(inputs),
                  'capabilities':copy.deepcopy(capabilities),'policy':copy.deepcopy(policy),'wrapper_argv':wrapper,**LIMITS},'operator_plan_digest')

def verify_operator_plan(plan,*,trusted_plan_digest):
    _raw(plan);a._fields(plan,PLAN_FIELDS);a._hash(trusted_plan_digest)
    a._self_digest(plan,'operator_plan_digest',plan['operator_plan_digest'])
    if digest(plan)!=trusted_plan_digest:raise SafeError('external operator plan digest refused')
    expected=make_operator_plan(plan['inputs'],capabilities=plan['capabilities'],policy=plan['policy'])
    if canonical(plan)!=canonical(expected):raise SafeError('operator plan recomputation refused')
    return expected

def make_guard_request(plan,*,trusted_plan_digest,challenge,requested_at,expires_at):
    plan=verify_operator_plan(plan,trusted_plan_digest=trusted_plan_digest);a._hash(challenge)
    start=e.timestamp(requested_at);end=e.timestamp(expires_at)
    if not 0<(end-start).total_seconds()<=plan['policy']['max_request_seconds']:raise SafeError('guard request lifetime refused')
    launch=plan['inputs']['launch_request']
    result=_seal({'schema':'trasporto-guard-request-v1','challenge':challenge,'operation_id':launch['operation'],
        'target_identity_digest':launch['host_identity_digest'],'operator_plan_digest':plan['operator_plan_digest'],
        'requested_at':requested_at,'expires_at':expires_at},'request_digest')
    _raw(result,65536);return result

def _request(request,plan,trusted_plan_digest):
    _object(request,'trasporto-guard-request-v1',REQUEST_FIELDS)
    expected=make_guard_request(plan,trusted_plan_digest=trusted_plan_digest,challenge=request['challenge'],
                               requested_at=request['requested_at'],expires_at=request['expires_at'])
    if canonical(request)!=canonical(expected):raise SafeError('guard request recomputation refused')
    return expected

def verify_control_record(record,*,request,plan,trusted_plan_digest,now):
    plan=verify_operator_plan(plan,trusted_plan_digest=trusted_plan_digest)
    request=_request(request,plan,trusted_plan_digest);now=e.now_utc(now)
    _object(record,'trasporto-current-checkpoint-v1',CONTROL_FIELDS)
    for k in ('challenge','target_identity_digest','transport_receipt_digest'):a._hash(record[k])
    _id(record['operation_id']);_id(record['authority_peer']);_checkpoint(record['checkpoint'])
    if (any(record[k]!=request[k] for k in ('challenge','operation_id','target_identity_digest')) or
        record['authority_peer']!=plan['policy']['authority_peer'] or record['checkpoint']!=plan['inputs']['expected_checkpoint']):
        raise SafeError('guard control binding refused')
    start=e.timestamp(request['requested_at']);observed=e.timestamp(record['observed_at']);end=e.timestamp(record['expires_at'])
    requested_end=e.timestamp(request['expires_at']);policy=plan['policy']
    if (not start<=observed<=now<end<=requested_end or not now<requested_end or
        not 0<(end-observed).total_seconds()<=policy['max_request_seconds'] or
        (now-observed).total_seconds()>policy['max_control_age_seconds']):raise SafeError('guard control time refused')
    return {'schema':'trasporto-control-check-v1','control_record_valid':True,'request_digest':request['request_digest'],
            'checkpoint_digest':digest(record['checkpoint']),**LIMITS}

def evaluate_guard(registry,permit,request,control_record,observation,*,plan,trusted_plan_digest,permit_policy,now):
    for value in (registry,permit,observation,permit_policy):_raw(value)
    plan=verify_operator_plan(plan,trusted_plan_digest=trusted_plan_digest)
    verify_control_record(control_record,request=request,plan=plan,trusted_plan_digest=trusted_plan_digest,now=now)
    now=e.now_utc(now)
    if type(registry) is not dict or type(permit) is not dict:raise SafeError('raw schema two guard authority required')
    e.schema(registry.get('schema'));e.schema(permit.get('schema'))
    a.evaluate_launch(registry,permit,plan['inputs']['launch_request'],trusted_checkpoint=control_record['checkpoint'],policy=permit_policy,now=now)
    if (permit['permit_digest']!=plan['inputs']['permit_digest'] or permit['authorization_digest']!=plan['inputs']['authorization_digest'] or
        e.timestamp(control_record['expires_at'])>e.timestamp(permit['expires_at'])):raise SafeError('guard permit binding refused')
    _object(observation,'trasporto-host-observation-v1',('identity','package','tools','service','official_version','observed_at',
            'raw_result_digest','writer_evidence','observation_digest'),a.MAX_DOCUMENT_BYTES)
    a._self_digest(observation,'observation_digest',observation['observation_digest']);a._hash(observation['raw_result_digest'])
    _identity(observation['identity']);_package(observation['package']);_tools(observation['tools']);_service(observation['service']);_version(observation['official_version'])
    start=e.timestamp(request['requested_at']);observed=e.timestamp(observation['observed_at'])
    if not start<=observed<=now or (now-observed).total_seconds()>plan['policy']['max_probe_age_seconds']:raise SafeError('guard probe time refused')
    for key in ('identity','package','service'):
        if observation[key]!=plan['inputs'][key]:raise SafeError('guard observation binding refused')
    if (sorted(observation['tools'],key=lambda x:x['id'])!=sorted(plan['inputs']['tools'],key=lambda x:x['id']) or
        observation['official_version']!=plan['capabilities']['official_version']):raise SafeError('guard observed tools refused')
    # Composition is already rechecked from raw plan; observed service is exact equal.
    state=registry['events'][-1]['state'];op=state['operation']
    binding={'registry_id':registry['registry_id'],'operation':op['id'],'source':op['source'],'target':op['target'],
             **{k:op[k] for k in ('parent_generation','target_generation','plan_digest','source_identity_digest','host_identity_digest')},
             'epoch':state['epoch'],**{k:permit[k] for k in ('predecessor_snapshot_digest','action_digest')}}
    e.verify_evidence_set(observation['writer_evidence'],plan['policy']['evidence_requirements'],binding=binding,now=now)
    if any(r['result']['writer_count']!=0 or e.timestamp(r['observed_from'])<start for r in observation['writer_evidence']):raise SafeError('guard current zero writers required')
    return {'schema':'trasporto-guard-check-v1','structurally_admissible':True,'operator_plan_digest':plan['operator_plan_digest'],
            'request_digest':request['request_digest'],'control_record_digest':digest(control_record),
            'observation_digest':observation['observation_digest'],'permit_digest':permit['permit_digest'],
            'checkpoint_digest':digest(control_record['checkpoint']),**LIMITS}


# S07 APIs are inert plans/reports. The v1 guard-shadow functions above retain
# their exact field sets and cannot certify S07 acceptance.
def compare_tail_metadata(before,after,*,policy,binding,now):
    """Compare complete constructor-selected metadata lists; never read contents.

    This pure report is not source authenticity. Manual admission additionally
    binds it through its independently selected proof context.
    """
    from .acceptance import _raw as bounded
    from .integrity import fields,relative
    bounded([before,after,policy,binding]);e.check_binding(binding);now=e.now_utc(now)
    fields(policy,('schema','binding_digest','freeze_watermark_digest','exceptions',
        'max_changes','max_changed_bytes','max_elapsed_seconds','expires_at'))
    if policy['schema']!='trasporto-tail-policy-v1' or policy['binding_digest']!=digest(binding):raise SafeError('tail-binding-refused')
    a._hash(policy['freeze_watermark_digest']);e.timestamp(policy['expires_at'])
    for k in ('max_changes','max_changed_bytes','max_elapsed_seconds'):e.integer(policy[k],0,2**31)
    if now>=e.timestamp(policy['expires_at']):raise SafeError('tail-policy-expired')
    def listing(value):
        fields(value,('schema','binding_digest','freeze_watermark_digest','observed_at','entries'))
        if value['schema']!='trasporto-tail-metadata-v1' or value['binding_digest']!=digest(binding) or value['freeze_watermark_digest']!=policy['freeze_watermark_digest']:raise SafeError('tail-watermark-drift')
        if e.timestamp(value['observed_at'])>now or type(value['entries']) is not list or len(value['entries'])>10000:raise SafeError('tail-listing-refused')
        found={}
        for row in value['entries']:
            fields(row,('root_id','path','sha256','mode','bytes'));_id(row['root_id']);relative(row['path']);a._hash(row['sha256'])
            e.integer(row['mode'],0,0o777);e.integer(row['bytes'],0)
            key=row['root_id']+'/'+row['path']
            if key in found:raise SafeError('tail-duplicate-path')
            found[key]=row
        return found
    left=listing(before);right=listing(after);start=e.timestamp(before['observed_at']);end=e.timestamp(after['observed_at'])
    blockers=[]
    if not start<=end<=now or (end-start).total_seconds()>policy['max_elapsed_seconds']:blockers.append('tail-time-budget')
    if type(policy['exceptions']) is not list or len(policy['exceptions'])>10000:raise SafeError('tail-exception-bound')
    exceptions={}
    for row in policy['exceptions']:
        fields(row,('root_id','path','allowed_changes','before_sha256','after_sha256','before_mode','after_mode','max_bytes','migration_purpose'))
        _id(row['root_id']);relative(row['path']);_id(row['migration_purpose']);e.integer(row['max_bytes'],0)
        key=row['root_id']+'/'+row['path']
        if key in exceptions or type(row['allowed_changes']) is not list or not row['allowed_changes'] or len(set(row['allowed_changes']))!=len(row['allowed_changes']) or any(c not in ('added','changed','deleted') for c in row['allowed_changes']):raise SafeError('tail-exception-refused')
        for k in ('before_sha256','after_sha256'):
            if row[k] is not None:a._hash(row[k])
        for k in ('before_mode','after_mode'):
            if row[k] is not None:e.integer(row[k],0,0o777)
        exceptions[key]=row
    changes=[];changed_bytes=0
    for path in sorted(set(left)|set(right)):
        old=left.get(path);new=right.get(path)
        if old==new:continue
        kind='added' if old is None else 'deleted' if new is None else 'changed'
        change={'path':path,'before_sha256':old['sha256'] if old else None,'after_sha256':new['sha256'] if new else None,
            'before_mode':old['mode'] if old else None,'after_mode':new['mode'] if new else None,'change':kind}
        changes.append(change);size=max(old['bytes'] if old else 0,new['bytes'] if new else 0);changed_bytes+=size
        exception=exceptions.get(path)
        if exception is None or kind not in exception['allowed_changes'] or size>exception['max_bytes'] or any(change[k]!=exception[k] for k in ('before_sha256','after_sha256','before_mode','after_mode')):
            blockers.append('tail-recapture:'+path)
    if len(changes)>policy['max_changes'] or changed_bytes>policy['max_changed_bytes']:blockers.append('tail-change-budget')
    return {'schema':'trasporto-tail-report-v1','binding_digest':digest(binding),'watermark_digest':policy['freeze_watermark_digest'],
        'before_digest':digest(before),'after_digest':digest(after),'policy_digest':digest(policy),'changes':changes,
        'blockers':blockers,'recapture_required':bool(blockers),'executed':False}


MANUAL_KINDS=('inspect','request-source-stop','verify-source-zero','record-source-release',
    'request-target-install-or-start','verify-target-activation','request-hard-accept',
    'request-business-release','request-recovery','request-failback','request-cleanup')


def _make_manual_without_capabilities(inputs,*,capabilities,policy,context,now):
    """Recompute the legacy guard; output no runnable executor or shell text.

    Current S06 capabilities do not authenticate lifecycle CLI side effects.
    Such commands remain explicitly blocked, with no guessed install/start argv.
    """
    from .acceptance import FixtureAcceptanceContext,PostActivationFixtureContext,_raw as bounded
    from .integrity import fields
    bounded([inputs,capabilities,policy]);now=e.now_utc(now)
    fields(inputs,('schema','binding','guard_inputs','guard_capabilities','guard_policy','registry','permit',
        'control_request','control_record','host_observation','materialization','environment','inventory',
        'prestage','tail','authorization','required_step_ids'))
    fields(policy,('schema','binding_digest','guard_plan_digest','capabilities_digest','required_step_ids','max_steps','max_input_bytes','total_seconds','expires_at'))
    if inputs['schema']!='trasporto-manual-inputs-v1' or policy['schema']!='trasporto-manual-policy-v1':raise SafeError('manual-schema-refused')
    e.check_binding(inputs['binding']);e.ids(inputs['required_step_ids'],32);e.ids(policy['required_step_ids'],32)
    e.integer(policy['max_steps'],1,32);e.integer(policy['max_input_bytes'],1,a.MAX_DOCUMENT_BYTES);e.integer(policy['total_seconds'],1,300)
    if len(canonical(inputs))>policy['max_input_bytes'] or now>=e.timestamp(policy['expires_at']):raise SafeError('manual-budget-or-expiry')
    if type(context) is PostActivationFixtureContext:context=context.historical
    if type(context) is not FixtureAcceptanceContext or context.binding!=inputs['binding']:raise SafeError('constructor-context-required')
    raw=context.read_s06()
    guard=make_operator_plan(inputs['guard_inputs'],capabilities=inputs['guard_capabilities'],policy=inputs['guard_policy'])
    if capabilities!=inputs['guard_capabilities'] or digest(capabilities)!=policy['capabilities_digest'] or digest(guard)!=policy['guard_plan_digest'] or digest(inputs['binding'])!=policy['binding_digest']:raise SafeError('manual-binding-refused')
    if inputs['materialization']!=context.plan or inputs['inventory']!=context.inventory or inputs['environment']!=context.backend.env_source:raise SafeError('manual-raw-proof-mismatch')
    # No caller-selected list may erase a required stop point. Full fixed flow
    # includes failure and cleanup branches but executes none of them.
    required=list(MANUAL_KINDS)
    if inputs['required_step_ids']!=required or policy['required_step_ids']!=required or len(required)>policy['max_steps']:raise SafeError('manual-required-stops-missing')
    blockers=list(raw['blockers'])+['official-lifecycle-capability-proof-required','fresh-lifecycle-authorization-required']
    from .authority_events import registry_data
    if inputs['registry'] is None:
        blockers.append('fresh-registry-required')
    else:
        state,_,_,checkpoint=registry_data(inputs['registry'])
        if checkpoint!=guard['inputs']['expected_checkpoint']:blockers.append('guard-checkpoint-drift')
        if state['operation'] is None or state['operation']['id']!=inputs['binding']['operation']:raise SafeError('manual-registry-operation-mismatch')
    if any(inputs[k] is None for k in ('permit','control_request','control_record','host_observation')):
        blockers.append('fresh-guard-and-permit-receipts-required')
    else:
        evaluate_guard(inputs['registry'],inputs['permit'],inputs['control_request'],inputs['control_record'],inputs['host_observation'],
            plan=guard,trusted_plan_digest=digest(guard),permit_policy=inputs['registry']['events'][-1]['policy']['permit_policy'],now=now)
    tail=inputs['tail']
    fields(tail,('before','after','policy'))
    checked_tail=compare_tail_metadata(tail['before'],tail['after'],policy=tail['policy'],binding=inputs['binding'],now=now)
    if checked_tail['watermark_digest']!=context.freeze_watermark_digest:raise SafeError('manual-watermark-drift')
    blockers.extend(checked_tail['blockers'])
    steps=[]
    for kind in required:
        steps.append({'step_id':kind,'kind':kind,'host_id':inputs['binding']['source' if kind in ('request-source-stop','verify-source-zero','record-source-release') else 'target'],
            'package_digest':digest(guard['inputs']['package']),'tool_digests':[x['sha256'] for x in guard['inputs']['tools']],
            'wrapper_digest':digest(guard['wrapper_argv']),'argv':[], 'plan_digest':digest(guard),
            'authorization_digest':digest(inputs['authorization']),'precondition_digests':[context.plan_digest,context.journal_digest,digest(checked_tail)],
            'next_receipt_kind':kind+'-receipt','service_start_side_effect':None,'executed':False})
    result={'schema':'trasporto-manual-plan-v1','inputs':copy.deepcopy(inputs),'capabilities':copy.deepcopy(capabilities),
        'policy':copy.deepcopy(policy),'steps':steps,'blockers':sorted(set(blockers)),'executable':False,
        'executed':False,'activation_allowed':False,'writers_started':[]}
    return _seal(result,'operator_plan_digest')


def verify_manual_operator_plan(plan,*,context,trusted_plan_digest,now):
    _raw(plan);a._hash(trusted_plan_digest)
    if digest(plan)!=trusted_plan_digest:raise SafeError('manual-external-digest-refused')
    expected=make_manual_operator_plan(plan['inputs'],capabilities=plan['capabilities'],policy=plan['policy'],context=context,now=now)
    if canonical(plan)!=canonical(expected):raise SafeError('manual-recomputation-refused')
    return expected


def _make_untrusted_terminal_receipt(inputs,*,policy,now):
    """Record unknown/residual facts without converting them into a cleanup grant."""
    from .acceptance import _raw as bounded
    from .integrity import fields
    bounded([inputs,policy]);now=e.now_utc(now)
    fields(policy,('schema','binding_digest','writer_classes','owner','expires_at'))
    if policy['schema']!='trasporto-terminal-policy-v1' or now>=e.timestamp(policy['expires_at']):raise SafeError('terminal-policy-refused')
    e.ids(policy['writer_classes'],64);_id(policy['owner']);a._hash(policy['binding_digest'])
    fields(inputs,('schema','outcome','binding','source','target','remaining_permits','partial_resources','key_copies','keep_awake','cleanup','owner'))
    if inputs['schema']!='trasporto-terminal-inputs-v1' or inputs['outcome'] not in ('success','failed','cancelled','rollback','blocked'):raise SafeError('terminal-schema-refused')
    e.check_binding(inputs['binding'])
    if digest(inputs['binding'])!=policy['binding_digest'] or inputs['owner']!=policy['owner']:raise SafeError('terminal-binding-refused')
    blockers=[]
    for side in ('source','target'):
        row=inputs[side];fields(row,('host_id','role','writer_classes','observation_digest','status'))
        if row['host_id']!=inputs['binding'][side] or row['status'] not in ('verified','unknown'):raise SafeError('terminal-host-refused')
        if row['role'] not in ('ACTIVE_WRITER','RELEASED','RECOVERY_TARGET','PREPARED_OFFLINE','HIBERNATED_STANDBY','unknown'):raise SafeError('terminal-role-refused')
        fields(row['writer_classes'],policy['writer_classes'])
        for count in row['writer_classes'].values():
            if count is not None:e.integer(count,0,1000000)
        if row['status']=='unknown' or row['role']=='unknown' or any(v is None for v in row['writer_classes'].values()):blockers.append(side+'-unknown')
        if row['observation_digest'] is None:blockers.append(side+'-observation-missing')
        else:a._hash(row['observation_digest'])
    if type(inputs['remaining_permits']) is not list or len(inputs['remaining_permits'])>256:raise SafeError('terminal-permit-bound')
    seen=set()
    for row in inputs['remaining_permits']:
        fields(row,('permit_digest','host_id','epoch','state','expires_at','evidence_digest'))
        for k in ('permit_digest','evidence_digest'):a._hash(row[k])
        if row['permit_digest'] in seen or row['host_id'] not in (inputs['binding']['source'],inputs['binding']['target']):raise SafeError('terminal-permit-refused')
        seen.add(row['permit_digest']);e.integer(row['epoch'],1);e.timestamp(row['expires_at'])
        if row['state'] not in ('current','revoked','expired','unknown'):raise SafeError('terminal-permit-state-refused')
        if row['state'] in ('current','unknown'):blockers.append('remaining-permit:'+row['permit_digest'])
    for key in ('partial_resources','key_copies','keep_awake','cleanup'):
        if type(inputs[key]) is not list or len(inputs[key])>10000:raise SafeError('terminal-resource-bound')
        identities=set()
        for row in inputs[key]:
            if key=='keep_awake':
                fields(row,('process_group_id','start_identity_digest','ownership_receipt_digest','state'))
                _id(row['process_group_id']);a._hash(row['start_identity_digest']);identity=row['process_group_id']
            else:
                fields(row,('resource_id','path','physical_identity_digest','content_digest','ownership_receipt_digest','state'))
                _id(row['resource_id']);a._path(row['path']);identity=row['resource_id']
                a._hash(row['physical_identity_digest']);a._hash(row['content_digest'])
            if identity in identities:raise SafeError('duplicate-resource')
            identities.add(identity);a._hash(row['ownership_receipt_digest'])
            if row['state'] not in ('retained','removed','stopped','unknown'):raise SafeError('terminal-resource-state-refused')
            if row['state'] not in ('removed','stopped'):blockers.append('residual-'+key+':'+identity)
    # Supplied receipt hashes are not authenticated cleanup/role evidence.
    # No report-only terminal success can close an operational migration.
    blockers.append('terminal-raw-proof-context-required')
    outcome='blocked' if blockers else inputs['outcome']
    return {'schema':'trasporto-terminal-receipt-v1','outcome':outcome,'binding_digest':digest(inputs['binding']),
        **{k:copy.deepcopy(inputs[k]) for k in ('source','target','remaining_permits','partial_resources','key_copies','keep_awake','cleanup','owner')},
        'blockers':sorted(set(blockers)),'next_action':{'kind':'obtain-fresh-terminal-proofs','owner':policy['owner'],'required_receipt_kind':'authenticated-terminal-facts'},
        'executed':False,'activation_allowed':False,'writers_started':[]}


def plan_failback(current_registry,new_registry,*,trusted_checkpoint,new_checkpoint,capture_binding,now):
    """Strictly new operation/generation/epoch, pure proposal, never restarts source."""
    from .authority_events import registry_data
    from .layers import check_packet
    current,_,_,cp=registry_data(current_registry);new,_,_,next_cp=registry_data(new_registry)
    if cp!=trusted_checkpoint or next_cp!=new_checkpoint or current['phase']!='ACTIVE' or new['phase']!='FREEZING' or current['operation'] is None or new['operation'] is None:raise SafeError('failback-fresh-registry-required')
    previous=current['operation'];op=new['operation'];check_packet(capture_binding)
    # New registry must extend this exact historical registry, not a fork.
    if new_registry['events'][:len(current_registry['events'])]!=current_registry['events'] or new['epoch']<=current['epoch'] or op['id']==previous['id'] or op['source']!=current['active_host'] or op['target']!=previous['source'] or op['parent_generation']!=current['active_generation'] or op['target_generation'] in (previous['parent_generation'],previous['target_generation']):raise SafeError('failback-new-generation-required')
    if (capture_binding['operation_id'],capture_binding['epoch'],capture_binding['approved_plan_digest'])!=(op['id'],new['epoch'],op['plan_digest']):raise SafeError('failback-capture-binding-refused')
    if e.timestamp(new_registry['events'][-1]['admitted_at'])>e.now_utc(now):raise SafeError('failback-future-record')
    return {'schema':'trasporto-failback-plan-v1','source':op['source'],'target':op['target'],'epoch':new['epoch'],
        'operation':op['id'],'generation':op['target_generation'],'blockers':['fresh-materialization-and-quarantine-required','new-lifecycle-authorization-required','new-900-second-acceptance-required'],
        'next_action':{'kind':'materialize-fresh-generation','required_receipt_kind':'formal-runtime-materialization'},
        'executed':False,'activation_allowed':False,'writers_started':[]}


class ManualFixtureContext:
    """Independently selected official lifecycle facts for generated fixtures.

    The reader supplies exact token arrays and explicit install/start side-effect
    facts. No CLI probing, command interpretation or execution happens here.
    """
    __slots__=('historical','reader','selected_digest','inputs_digest')
    def __init__(self,*,historical,reader,selected_capability_digest,selected_inputs_digest):
        from .acceptance import FixtureAcceptanceContext
        if type(historical) is not FixtureAcceptanceContext or not callable(reader):raise SafeError('manual-fixture-context-required')
        a._hash(selected_capability_digest);a._hash(selected_inputs_digest)
        self.historical=historical;self.reader=reader;self.selected_digest=selected_capability_digest;self.inputs_digest=selected_inputs_digest
    def __reduce__(self):raise TypeError('fixture context cannot be serialized')
    def read(self,inputs,guard,now):
        from .integrity import fields
        raw=self.reader();_raw(raw)
        fields(raw,('schema','binding_digest','package_digest','tool_digests','help_digest','observed_at','expires_at','commands'))
        if raw['schema']!='trasporto-fixture-official-lifecycle-v1' or digest(raw)!=self.selected_digest or digest(inputs)!=self.inputs_digest:raise SafeError('manual-selected-proof-mismatch')
        if raw['binding_digest']!=digest(inputs['binding']) or raw['package_digest']!=digest(guard['inputs']['package']) or raw['tool_digests']!=[t['sha256'] for t in guard['inputs']['tools']] or raw['help_digest']!=guard['capabilities']['help_digest']:raise SafeError('manual-capability-binding-mismatch')
        if not e.timestamp(raw['observed_at'])<=e.now_utc(now)<e.timestamp(raw['expires_at']):raise SafeError('manual-capability-expired')
        if type(raw['commands']) is not list or len(raw['commands'])!=len(MANUAL_KINDS):raise SafeError('manual-command-set-required')
        found={}
        for command in raw['commands']:
            fields(command,('kind','argv','service_start_side_effect','next_receipt_kind'))
            kind=command['kind']
            if kind not in MANUAL_KINDS or kind in found or type(command['service_start_side_effect']) is not bool:raise SafeError('manual-command-refused')
            _argv(command['argv'],empty=True);_id(command['next_receipt_kind'])
            if kind=='request-target-install-or-start' and command['service_start_side_effect'] is not True:raise SafeError('install-start-side-effect-required')
            if kind=='request-source-stop' and command['service_start_side_effect'] is not False:raise SafeError('source-stop-must-not-start')
            if kind in ('request-source-stop','request-target-install-or-start'):
                tools={t['id']:t for t in guard['inputs']['tools']}
                runtime=tools[guard['capabilities']['runtime_tool_id']]['path'];app=tools[guard['capabilities']['application_tool_id']]['path']
                argv=command['argv'];allowed=('stop',) if kind=='request-source-stop' else ('install','start')
                if len(argv)!=4 or argv[:3]!=[runtime,app,'gateway'] or argv[3] not in allowed:raise SafeError('official-lifecycle-command-required')
            found[kind]=command
        return found


def make_manual_operator_plan(inputs,*,capabilities,policy,context,now):
    if type(context) is not ManualFixtureContext:
        return _make_manual_without_capabilities(inputs,capabilities=capabilities,policy=policy,context=context,now=now)
    result=_make_manual_without_capabilities(inputs,capabilities=capabilities,policy=policy,context=context.historical,now=now)
    guard=make_operator_plan(inputs['guard_inputs'],capabilities=inputs['guard_capabilities'],policy=inputs['guard_policy'])
    commands=context.read(inputs,guard,now)
    from .authority_events import AUTH_FIELDS
    authorization=inputs['authorization'];a._fields(authorization,AUTH_FIELDS);e.schema(authorization['schema'])
    a._self_digest(authorization,'authorization_digest',authorization['authorization_digest'])
    _id(authorization['authorization_id']);_id(authorization['principal'])
    if any(authorization[k]!=inputs['binding'][k] for k in ('registry_id','operation','epoch','predecessor_snapshot_digest','action_digest')) or not e.timestamp(authorization['issued_at'])<=e.now_utc(now)<e.timestamp(authorization['expires_at']):raise SafeError('manual-authorization-binding-required')
    for step in result['steps']:
        selected=commands[step['kind']]
        step.update(argv=copy.deepcopy(selected['argv']),service_start_side_effect=selected['service_start_side_effect'],next_receipt_kind=selected['next_receipt_kind'])
    # A source-stop/target-start plan still names future manual receipts. An
    # authenticated fixture capability removes only "unknown official behavior".
    result['blockers']=[b for b in result['blockers'] if b not in ('official-lifecycle-capability-proof-required','fresh-lifecycle-authorization-required')]
    result.pop('operator_plan_digest');return _seal(result,'operator_plan_digest')


class TerminalFixtureContext:
    """Exact generated raw terminal facts plus complete task-resource inventory."""
    __slots__=('reader','registry_reader','inputs_digest','checkpoint','resource_ids','acceptance_context','acceptance_policy')
    def __init__(self,*,reader,registry_reader,selected_inputs_digest,trusted_checkpoint,resource_ids,acceptance_context=None,acceptance_policy=None):
        if not callable(reader) or not callable(registry_reader):raise SafeError('terminal-fixture-reader-required')
        a._hash(selected_inputs_digest);_checkpoint(trusted_checkpoint);e.ids(resource_ids,10000,empty=True)
        self.reader=reader;self.registry_reader=registry_reader;self.inputs_digest=selected_inputs_digest
        self.checkpoint=copy.deepcopy(trusted_checkpoint);self.resource_ids=tuple(resource_ids)
        from .acceptance import PostActivationFixtureContext
        if acceptance_context is not None and type(acceptance_context) is not PostActivationFixtureContext:raise SafeError('terminal-acceptance-context-required')
        self.acceptance_context=acceptance_context;self.acceptance_policy=copy.deepcopy(acceptance_policy)
    def __reduce__(self):raise TypeError('fixture context cannot be serialized')
    def read(self,inputs,now):
        from .authority_events import registry_data
        raw=self.reader();_raw(raw)
        if raw!=inputs or digest(raw)!=self.inputs_digest:raise SafeError('terminal-raw-selection-mismatch')
        registry=self.registry_reader();state,_,authority,cp=registry_data(registry)
        if cp!=self.checkpoint or cp['epoch']!=inputs['binding']['epoch'] or e.timestamp(registry['events'][-1]['admitted_at'])>e.now_utc(now):raise SafeError('terminal-current-checkpoint-required')
        op=state['operation']
        if op is None or (op['id'],op['source'],op['target'],op['target_generation'])!=(inputs['binding']['operation'],inputs['binding']['source'],inputs['binding']['target'],inputs['binding']['target_generation']):raise SafeError('terminal-authority-binding-mismatch')
        roles={r['id']:r['role'] for r in state['hosts']}
        for side in ('source','target'):
            if inputs[side]['role']!=roles[inputs[side]['host_id']]:raise SafeError('terminal-role-binding-mismatch')
        issued={p['permit_digest']:p for p in authority['issued_permits'].values()}
        reported={p['permit_digest']:p for p in inputs['remaining_permits']}
        active=state['active_permit_digest']
        if active is not None and active not in reported:raise SafeError('terminal-active-permit-missing')
        for key,row in reported.items():
            permit=issued.get(key)
            if permit is None:raise SafeError('terminal-unissued-permit')
            expected='expired' if e.now_utc(now)>=e.timestamp(permit['expires_at']) else 'current' if key==active else 'revoked'
            if (row['host_id']!=permit['host'] or row['epoch']!=permit['epoch'] or
                    e.timestamp(row['expires_at'])!=e.timestamp(permit['expires_at']) or
                    row['state'] not in (expected,'unknown')):raise SafeError('terminal-permit-authority-mismatch')
        resources=[r['resource_id'] for key in ('partial_resources','key_copies','cleanup') for r in inputs[key]]
        resources.extend(r['process_group_id'] for r in inputs['keep_awake'])
        if sorted(resources)!=sorted(self.resource_ids):raise SafeError('terminal-complete-resources-required')
        if inputs['outcome']=='success':
            from .acceptance import evaluate_acceptance
            if self.acceptance_context is None:raise SafeError('terminal-raw-hard-acceptance-required')
            requirements=self.acceptance_context.historical.backend.requirements
            required=set(requirements['writer_classes'])
            if any(set(inputs[side]['writer_classes'])!=required for side in ('source','target')):
                raise SafeError('terminal-complete-writer-classes-required')
            if inputs['target']['writer_classes']!=requirements['target_class_counts']:
                raise SafeError('terminal-target-count-mismatch')
            if active is None or reported[active]['state']!='current':raise SafeError('terminal-current-target-permit-required')
            report=evaluate_acceptance(self.acceptance_context,self.acceptance_policy,binding=inputs['binding'],now=now)
            if not report['hard_complete'] or report['blockers']:raise SafeError('terminal-hard-acceptance-incomplete')
        return state


def make_terminal_receipt(inputs,*,policy,now,context=None):
    result=_make_untrusted_terminal_receipt(inputs,policy=policy,now=now)
    if context is None:return result
    if type(context) is not TerminalFixtureContext:raise SafeError('terminal-fixture-context-required')
    state=context.read(inputs,now)
    blockers=[b for b in result['blockers'] if b!='terminal-raw-proof-context-required']
    if inputs['outcome']=='success':
        if state['phase']!='ACTIVE' or state['active_host']!=inputs['binding']['target'] or any(v!=0 for v in inputs['source']['writer_classes'].values()) or not any(type(v) is int and v>0 for v in inputs['target']['writer_classes'].values()):
            blockers.append('terminal-success-not-observed')
        # The still-valid active target permit is intentionally reported, not
        # revoked merely to make a success receipt look empty.
        for row in inputs['remaining_permits']:
            if row['state']=='current' and row['host_id']==state['active_host'] and row['epoch']==state['epoch'] and row['permit_digest']==state['active_permit_digest'] and e.now_utc(now)<e.timestamp(row['expires_at']):
                blockers=[b for b in blockers if b!='remaining-permit:'+row['permit_digest']]
    result.update(outcome='blocked' if blockers else inputs['outcome'],blockers=sorted(set(blockers)),evidence_scope='fixture')
    kind='obtain-fresh-terminal-proofs' if blockers else 'observe-soft-window' if inputs['outcome']=='success' else 'prepare-fresh-recovery-generation'
    result['next_action']={'kind':kind,'owner':policy['owner'],'required_receipt_kind':'authenticated-terminal-facts' if blockers else 'soft-window-report' if inputs['outcome']=='success' else 'new-generation-recovery-plan'}
    return result
