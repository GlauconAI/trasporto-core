"""Bounded fixture acceptance algorithms; no collectors, services or authority writes.

Contexts are constructor selections, not JSON credentials. Current S06 only
certifies FREEZING: post-activation provenance is deliberately fail-closed.
"""
import copy
import datetime
import time
from . import authority as a, evidence as e
from .integrity import SafeError, canonical, digest, fields, identifier, relative, _deadline_check

FLAGS = dict(executed=False, runtime_observed=False, distributed_fence=False,
             production_authorization=False, production_adoption_ready=False,
             activation_allowed=False, writers_started=[])
CATEGORIES = frozenset(('source-writer', 'target-writer', 'rpc', 'port', 'log',
    'agent', 'channel', 'session', 'memory', 'orchestrator', 'plugin', 'skill',
    'provider-auth', 'vault', 'nas', 'cron', 'onboarding'))
POLICY_FIELDS = ('schema','inventory_digest','requirements','hard_window_seconds',
    'soft_window_seconds','clock_skew_seconds','max_input_bytes','max_records',
    'max_checks','max_depth','max_work_units','total_seconds','policy_digest')
CHECK_FIELDS = ('check_id','category','subject_id','host_id','required',
                'producer_ids','max_age_seconds','max_gap_seconds')
OBS_FIELDS = ('record_id','check_id','producer_id','host_id','physical_identity_digest',
    'binding','observed_from','observed_until','expires_at','source_proof_digest',
    'raw_result_digest','result')


def _raw(value, *, maximum=8*1024*1024, depth=32, work=100000, deadline=None):
    stack=[(value,0)]; count=0
    while stack:
        _deadline_check(deadline); item, level=stack.pop(); count+=1
        if count>work or level>depth: raise SafeError('acceptance-budget-exceeded')
        if type(item) is dict:
            if any(type(k) is not str for k in item): raise SafeError('exact-json-required')
            stack.extend((v,level+1) for v in item.values())
        elif type(item) is list: stack.extend((v,level+1) for v in item)
        elif type(item) not in (str,int,bool,type(None)): raise SafeError('exact-json-required')
    if len(canonical(value,_deadline=deadline))>maximum: raise SafeError('acceptance-budget-exceeded')


def _policy(policy):
    _raw(policy);fields(policy,POLICY_FIELDS)
    if policy['schema']!='trasporto-acceptance-policy-v1': raise SafeError('acceptance-schema-refused')
    a._hash(policy['inventory_digest']);a._self_digest(policy,'policy_digest',policy['policy_digest'])
    e.integer(policy['hard_window_seconds'],900,86400);e.integer(policy['soft_window_seconds'],86400,86400)
    e.integer(policy['clock_skew_seconds'],0,0)
    for key,high in (('max_input_bytes',8*1024*1024),('max_records',10000),('max_checks',4096),
                     ('max_depth',64),('max_work_units',1000000),('total_seconds',300)):
        e.integer(policy[key],1,high)
    if type(policy['requirements']) is not list or not 1<=len(policy['requirements'])<=policy['max_checks']:
        raise SafeError('required-checks-missing')
    found={}
    for check in policy['requirements']:
        fields(check,CHECK_FIELDS)
        for key in ('check_id','subject_id','host_id'): identifier(check[key])
        if type(check['category']) is not str or check['category'] not in CATEGORIES or type(check['required']) is not bool: raise SafeError('check-category-refused')
        e.ids(check['producer_ids'],64);e.integer(check['max_age_seconds'],1,172800)
        e.integer(check['max_gap_seconds'],0,0)
        if check['check_id'] in found: raise SafeError('duplicate-check')
        found[check['check_id']]=check
    if not any(c['required'] for c in found.values()): raise SafeError('empty-required-set')
    return found


def derive_required_checks(inventory):
    """Retain every selected leaf; inventory additions cannot silently disappear."""
    _raw(inventory);fields(inventory,('schema','resources'))
    if inventory['schema']!='trasporto-acceptance-inventory-v1' or type(inventory['resources']) is not list or not inventory['resources']:
        raise SafeError('inventory-incomplete')
    result=[];seen=set()
    for row in inventory['resources']:
        fields(row,('category','subject_id','host_id','required','producer_ids','max_age_seconds'))
        if type(row['category']) is not str or row['category'] not in CATEGORIES or type(row['required']) is not bool: raise SafeError('inventory-unclassified')
        for k in ('subject_id','host_id'):identifier(row[k])
        e.ids(row['producer_ids'],64);e.integer(row['max_age_seconds'],1,172800)
        key=(row['category'],row['subject_id'],row['host_id'])
        if key in seen:raise SafeError('inventory-duplicate')
        seen.add(key)
        # Hash avoids truncation/collision from long concatenated identifiers.
        result.append({'check_id':digest(list(key)),**copy.deepcopy(row),'max_gap_seconds':0})
    if not any(r['required'] for r in result):raise SafeError('empty-required-set')
    return sorted(result,key=lambda r:r['check_id'])


def _inventory_lineage(inventory,backend,binding):
    rows=inventory['resources'];categories={row['category'] for row in rows}
    if categories!=CATEGORIES:raise SafeError('inventory-category-coverage-required')
    selected={(row['category'],row['subject_id'],row['host_id']) for row in rows if row['required']}
    for writer in backend.requirements['writer_classes']:
        for side in ('source','target'):
            if (side+'-writer',writer,binding[side]) not in selected:raise SafeError('inventory-writer-class-missing')
    for resource in backend.env_source['selection']['resources']:
        if resource['required'] and resource['kind'] in ('plugin','skill') and (resource['kind'],resource['resource_id'],binding['target']) not in selected:
            raise SafeError('inventory-selected-resource-missing')


class FixtureAcceptanceContext:
    """Fixed S06 backend plus selected generated observations. Never serializable.

    Constructor digests are dependency injection by trusted fixture code; JSON
    cannot select validators, filesystem roots, reader code or observation bytes.
    No live collector is provided. S06 FREEZING is not post-activation evidence.
    """
    __slots__=('backend','plan','plan_digest','journal_digest','inventory','inventory_digest',
               'observations','selected_digests','binding','freeze_watermark_digest','historical_registry','historical_validation','historical_receipt','historical_files')
    def __init__(self, *, backend, materialization_plan, trusted_plan_digest,
                 trusted_journal_head_digest, inventory, selected_inventory_digest,
                 observations, selected_observation_digests, binding, freeze_watermark_digest):
        from .materialize import FixtureBackend
        if type(backend) is not FixtureBackend:raise SafeError('fixture-context-required')
        for d in (trusted_plan_digest,trusted_journal_head_digest,selected_inventory_digest,freeze_watermark_digest):a._hash(d)
        e.check_binding(binding);derive_required_checks(inventory);_inventory_lineage(inventory,backend,binding);_raw(observations)
        if digest(inventory)!=selected_inventory_digest or digest(materialization_plan)!=trusted_plan_digest:
            raise SafeError('constructor-binding-mismatch')
        if type(observations) is not list or type(selected_observation_digests) not in (list,tuple):raise SafeError('fixture-context-required')
        if len(observations)!=len(selected_observation_digests) or len(set(selected_observation_digests))!=len(selected_observation_digests):raise SafeError('observation-selection-mismatch')
        for d in selected_observation_digests:a._hash(d)
        if [digest(o) for o in observations]!=list(selected_observation_digests):raise SafeError('observation-selection-mismatch')
        self.backend=backend;self.plan=copy.deepcopy(materialization_plan);self.plan_digest=trusted_plan_digest
        self.journal_digest=trusted_journal_head_digest;self.inventory=copy.deepcopy(inventory)
        self.inventory_digest=selected_inventory_digest;self.observations=copy.deepcopy(observations)
        self.selected_digests=tuple(selected_observation_digests);self.binding=copy.deepcopy(binding)
        self.freeze_watermark_digest=freeze_watermark_digest
        self.historical_registry=copy.deepcopy(backend.capture.current_reader()['registry'])
        self.historical_validation=None;self.historical_receipt=None;self.historical_files=None
        self.read_s06()
    def __reduce__(self):raise TypeError('fixture context cannot be serialized')
    def read_s06(self):
        from .materialize import plan_fixture_withdrawal
        # This existing verifier rechecks journal, raw restore, formal-root byte
        # manifests, fresh target proofs, currentness, environment and tools.
        if digest(self.plan)!=self.plan_digest or digest(self.inventory)!=self.inventory_digest:
            raise SafeError('constructor-selection-drift')
        if tuple(digest(o) for o in self.observations)!=self.selected_digests:raise SafeError('constructor-selection-drift')
        refs=self.plan['inputs']['policy']['binding_refs'];capture=refs['binding']
        if (capture['operation_id'],capture['epoch'],capture['target_identity_digest'])!=(self.binding['operation'],self.binding['epoch'],self.binding['host_identity_digest']):
            raise SafeError('s06-binding-mismatch')
        from .integrity import read_json,safe_path
        from .materialize import inspect_fixture_journal
        from .relocation import _tree_snapshot,validate
        from .inventory import physical_identity
        if self.historical_validation is None:
            checked=plan_fixture_withdrawal(self.plan,trusted_plan_digest=self.plan_digest,
                trusted_journal_head_digest=self.journal_digest,backend=self.backend)
            if checked['blockers']:raise SafeError('historical-s06-readback-required')
            receipt=read_json(self.backend.journal_root/'receipt.json',max_bytes=self.backend.budgets['max_document_bytes'])
            validate('MaterializationReceipt',receipt)
            self.historical_receipt=copy.deepcopy(receipt);self.historical_validation=copy.deepcopy(checked)
            from .transport import _metadata
            self.historical_files={p.name:(_metadata(p,self.backend.budgets['max_document_bytes']),physical_identity(p)) for p in self.backend.journal_root.iterdir()}
        # Historical S06 lineage remains immutable when the same authority moves
        # to VERIFYING. Recheck journal and actual roots, never rerun FREEZING as
        # if it were the fresh post-activation authority (source does that).
        deadline=time.monotonic()+self.plan['inputs']['policy']['budgets']['total_seconds']
        checked=inspect_fixture_journal(self.plan,trusted_plan_digest=self.plan_digest,
            trusted_journal_head_digest=self.journal_digest,backend=self.backend)
        receipt=read_json(self.backend.journal_root/'receipt.json',max_bytes=self.backend.budgets['max_document_bytes'],_deadline=deadline)
        if checked['blockers'] or receipt!=self.historical_receipt:raise SafeError('historical-s06-drift')
        from .transport import _metadata
        current_files={p.name:(_metadata(p,self.backend.budgets['max_document_bytes'],deadline=deadline),physical_identity(p)) for p in self.backend.journal_root.iterdir()}
        if current_files!=self.historical_files:raise SafeError('historical-s06-proof-drift')
        proofs={row['root_id']:row for row in receipt['root_verifications']}
        for row in self.plan['root_publications']:
            path=safe_path(row['final_root']['path'],_deadline=deadline)
            snapshot=_tree_snapshot(path,self.backend.budgets,deadline);proof=proofs[row['root_id']]
            if physical_identity(path)!=proof['physical_identity_digest'] or digest(snapshot['entries'],_deadline=deadline)!=proof['content_digest']:raise SafeError('historical-s06-root-drift')
            quarantine=row['quarantine_root']
            if quarantine is not None:
                retained=safe_path(quarantine['path'],_deadline=deadline)
                inventory=next(i for i in self.plan['inputs']['inventory'] if i['root_id']==row['root_id'])
                action=next(i for i in self.historical_validation['actions'] if i['root_id']==row['root_id'])
                actual=_tree_snapshot(retained,self.backend.budgets,deadline)
                if (actual['entries']!=inventory['entries'] or
                        physical_identity(retained)!=action['expected_quarantine_identity_digest']):
                    raise SafeError('historical-s06-retained-drift')
        return copy.deepcopy(self.historical_validation)


def _merge(intervals):
    out=[]
    for start,end in sorted(intervals):
        if out and start<=out[-1][1]:out[-1]=(out[-1][0],max(out[-1][1],end))
        else:out.append((start,end))
    return out


def _intersection(groups, *, deadline=None, max_work=1000000):
    common=groups[0] if groups else [];work=0
    for group in groups[1:]:
        result=[];i=j=0
        while i<len(common) and j<len(group):
            _deadline_check(deadline);work+=1
            if work>max_work:raise SafeError('acceptance-budget-exceeded')
            a,b=common[i];c,d=group[j]
            if max(a,c)<=min(b,d):result.append((max(a,c),min(b,d)))
            if b<=d:i+=1
            else:j+=1
        common=result
    return common


def _success(result,category):
    if category in ('source-writer','target-writer'):
        fields(result,('status','count','continuous'))
        e.integer(result['count'],0,1000000)
        return result['status']=='pass' and result['continuous'] is True and (result['count']==0 if category=='source-writer' else result['count']>=0)
    fields(result,('status','continuous'))
    return result['status']=='pass' and result['continuous'] is True


def evaluate_continuous_windows(observations, policy, *, binding, now):
    """Pure UNAUTHENTICATED interval algorithm, never an admission certificate.

    Input intervals describe continuous collector observations, not two samples.
    Failed/unknown records poison coverage; no positive gaps are interpolated.
    """
    checks=_policy(policy);e.check_binding(binding);now=e.now_utc(now)
    deadline=time.monotonic()+policy['total_seconds']
    _raw(observations,maximum=policy['max_input_bytes'],depth=policy['max_depth'],work=policy['max_work_units'],deadline=deadline)
    if type(observations) is not list or len(observations)>policy['max_records']:raise SafeError('observation-bound')
    required={k:v for k,v in checks.items() if v['required']};intervals={k:[] for k in required};blockers=[];seen=set();windows=set()
    for row in observations:
        _deadline_check(deadline);fields(row,OBS_FIELDS)
        rid=row['record_id'];identifier(rid)
        if rid in seen:raise SafeError('duplicate-observation')
        seen.add(rid);cid=row['check_id']
        if cid not in checks:raise SafeError('unknown-check')
        check=checks[cid];e.check_binding(row['binding'])
        for k in ('physical_identity_digest','source_proof_digest','raw_result_digest'):a._hash(row[k])
        host=binding['source'] if check['category']=='source-writer' else binding['target']
        physical=binding['source_identity_digest'] if check['category']=='source-writer' else binding['host_identity_digest']
        if row['binding']!=binding or row['host_id']!=check['host_id'] or row['host_id']!=host or row['physical_identity_digest']!=physical or row['producer_id'] not in check['producer_ids']:
            raise SafeError('observation-binding-mismatch')
        start=e.timestamp(row['observed_from']);end=e.timestamp(row['observed_until']);expiry=e.timestamp(row['expires_at'])
        key=(cid,start,end)
        if key in windows:raise SafeError('duplicate-interval')
        windows.add(key)
        if not start<end<=now<expiry or (now-end).total_seconds()>check['max_age_seconds']:
            blockers.append('invalid-window:'+cid);continue
        success=_success(row['result'],check['category'])
        if not success:
            if cid in required:blockers.append('failed-or-unknown:'+cid)
        elif cid in required:intervals[cid].append((start,end))
    for cid,values in intervals.items():
        if not values:blockers.append('missing-check:'+cid)
    common=_intersection([_merge(v) for v in intervals.values()],deadline=deadline,max_work=policy['max_work_units'])
    hard=next(((x,x+datetime.timedelta(seconds=policy['hard_window_seconds'])) for x,y in common if (y-x).total_seconds()>=policy['hard_window_seconds']),None)
    # Soft window begins AFTER the hard interval. It cannot repair a hard gap.
    soft=None
    if hard:
        soft=next(((max(x,hard[1]),y) for x,y in common if (y-max(x,hard[1])).total_seconds()>=86400),None)
    encode=lambda pair:[v.isoformat() for v in pair] if pair else None
    return {'schema':'trasporto-continuous-window-analysis-v1','authenticated':False,
        'required_check_ids':sorted(required),'hard_interval':encode(hard),
        'hard_window_covered':bool(hard) and not blockers,'soft_interval':encode(soft),
        'soft_window_covered':bool(soft) and not blockers,'blockers':sorted(set(blockers)),**copy.deepcopy(FLAGS)}


def _evaluate_pre_activation(evidence, policy, *, binding, now):
    if type(evidence) is not FixtureAcceptanceContext:raise SafeError('constructor-context-required')
    checks=_policy(policy)
    if evidence.binding!=binding or digest(evidence.inventory)!=policy['inventory_digest'] or sorted(checks.values(),key=lambda c:c['check_id'])!=derive_required_checks(evidence.inventory):
        raise SafeError('full-inventory-required')
    raw=evidence.read_s06()
    analysis=evaluate_continuous_windows(evidence.observations,policy,binding=binding,now=now)
    blockers=list(analysis['blockers'])+raw['blockers']
    # A valid FREEZING journal is insufficient to attest VERIFYING/ACTIVE facts.
    # No bool, selected hash or legacy hard-check aggregate upgrades that trust.
    blockers.append('post-activation-source-proof-unavailable')
    return {'schema':'trasporto-acceptance-report-v1','evidence_scope':'fixture',
        'binding_digest':digest(binding),'policy_digest':policy['policy_digest'],
        'inventory_digest':policy['inventory_digest'],'proof_digests':[evidence.plan_digest,evidence.journal_digest],
        'required_check_ids':analysis['required_check_ids'],'hard_interval':analysis['hard_interval'],
        'hard_complete':False,'soft_interval':analysis['soft_interval'],'soft_complete':False,
        'blockers':sorted(set(blockers)),**copy.deepcopy(FLAGS)}


class FixtureObservationSource:
    """Trusted fixture constructor selects reader and raw producer documents.

    Reader is a bounded generated-data reader, never an executable selected by
    JSON. The capability proves only fixture provenance, never live auth.
    """
    __slots__=('reader','registry_reader','checkpoint','selected','inventory_digest')
    def __init__(self, *, reader, registry_reader, trusted_checkpoint,
                 selected_raw_digests, selected_inventory_digest):
        if not callable(reader) or not callable(registry_reader):raise SafeError('fixture-reader-required')
        from .operator import _checkpoint
        _checkpoint(trusted_checkpoint);a._hash(selected_inventory_digest)
        if type(selected_raw_digests) not in (list,tuple) or not selected_raw_digests or len(selected_raw_digests)>10000:raise SafeError('raw-selection-required')
        for value in selected_raw_digests:a._hash(value)
        if len(set(selected_raw_digests))!=len(selected_raw_digests):raise SafeError('duplicate-raw-selection')
        self.reader=reader;self.registry_reader=registry_reader;self.checkpoint=copy.deepcopy(trusted_checkpoint)
        self.selected=tuple(selected_raw_digests);self.inventory_digest=selected_inventory_digest
    def __reduce__(self):raise TypeError('fixture source cannot be serialized')
    def authenticate(self, observations, *, binding, inventory_digest, now, deadline, ancestor_registry):
        from .authority_events import registry_data
        _deadline_check(deadline);registry=self.registry_reader();_raw(registry,deadline=deadline)
        state,_,authority_context,cp=registry_data(registry);_deadline_check(deadline)
        from .authority_events import verify_permit_two
        permit=authority_context['permit']
        if permit is None:raise SafeError('fresh-fixture-permit-required')
        verify_permit_two(permit,registry=registry,trusted_checkpoint=self.checkpoint,policy=registry['events'][-1]['policy']['permit_policy'],now=now)
        if e.timestamp(registry['events'][-1]['admitted_at'])>e.now_utc(now):raise SafeError('future-fixture-checkpoint')
        op=state['operation']
        registry_data(ancestor_registry)
        if registry['events'][:len(ancestor_registry['events'])]!=ancestor_registry['events']:raise SafeError('s06-s07-lineage-mismatch')
        if cp!=self.checkpoint or cp['epoch']!=binding['epoch'] or op is None or state['phase']!='VERIFYING' or state['active_host']!=binding['target'] or state['active_generation']!=binding['target_generation']:
            raise SafeError('fresh-fixture-checkpoint-required')
        expected={'registry_id':registry['registry_id'],'operation':op['id'],'source':op['source'],'target':op['target'],
            **{k:op[k] for k in ('parent_generation','target_generation','plan_digest','source_identity_digest','host_identity_digest')},
            'epoch':state['epoch'],'predecessor_snapshot_digest':registry['registry_digest'],'action_digest':digest({'schema':2,'kind':'hard-accept'})}
        if expected!=binding or inventory_digest!=self.inventory_digest:raise SafeError('fixture-source-binding-mismatch')
        _deadline_check(deadline);raw=self.reader();_raw(raw,deadline=deadline)
        if type(raw) is not list or tuple(digest(r) for r in raw)!=self.selected or len(raw)!=len(observations):raise SafeError('raw-producer-selection-mismatch')
        bydigest={digest(r):r for r in raw}
        activated=max(e.timestamp(event['admitted_at']) for event in registry['events'] if event['kind']=='observe-activation' and event['state']['operation']['id']==binding['operation'])
        for row in observations:
            _deadline_check(deadline)
            if e.timestamp(row['observed_from'])<activated:raise SafeError('observation-before-activation')
            producer=bydigest.get(row['source_proof_digest'])
            if producer is None:raise SafeError('raw-producer-required')
            fields(producer,('schema','record_id','check_id','producer_id','host_id','physical_identity_digest','binding',
                'observed_from','observed_until','expires_at','collector_semantics','raw_result'))
            if producer['schema']!='trasporto-generated-continuous-probe-v1' or producer['collector_semantics']!='continuous-interval':raise SafeError('continuous-producer-required')
            if any(producer[k]!=row[k] for k in ('record_id','check_id','producer_id','host_id','physical_identity_digest','binding','observed_from','observed_until','expires_at')):
                raise SafeError('raw-producer-binding-mismatch')
            if producer['raw_result']!=row['result'] or digest(producer['raw_result'])!=row['raw_result_digest']:raise SafeError('raw-result-mismatch')
        return digest(registry)


# The explicit fixture-only extension is separate from the S06 constructor so
# historical FREEZING proofs cannot be silently interpreted as current ACTIVE.
class PostActivationFixtureContext:
    __slots__=('historical','source')
    def __init__(self, *, historical, source):
        if type(historical) is not FixtureAcceptanceContext or type(source) is not FixtureObservationSource:raise SafeError('fixture-context-required')
        self.historical=historical;self.source=source
    def __reduce__(self):raise TypeError('fixture context cannot be serialized')


def evaluate_acceptance(evidence, policy, *, binding, now):
    if type(evidence) is FixtureAcceptanceContext:
        return _evaluate_pre_activation(evidence,policy,binding=binding,now=now)
    if type(evidence) is not PostActivationFixtureContext:raise SafeError('constructor-context-required')
    historical=evidence.historical;checks=_policy(policy)
    _inventory_lineage(historical.inventory,historical.backend,binding)
    if historical.binding!=binding or digest(historical.inventory)!=policy['inventory_digest'] or sorted(checks.values(),key=lambda c:c['check_id'])!=derive_required_checks(historical.inventory):raise SafeError('full-inventory-required')
    deadline=time.monotonic()+policy['total_seconds']
    raw=historical.read_s06();_deadline_check(deadline)
    registry_digest=evidence.source.authenticate(historical.observations,binding=binding,
        inventory_digest=historical.inventory_digest,now=now,deadline=deadline,
        ancestor_registry=historical.historical_registry)
    analysis=evaluate_continuous_windows(historical.observations,policy,binding=binding,now=now)
    for row in historical.observations:
        check=checks[row['check_id']]
        if check['category']=='target-writer' and row['result']['count']!=historical.backend.requirements['target_class_counts'][check['subject_id']]:
            analysis['blockers'].append('target-writer-class-count-mismatch:'+check['subject_id'])
    blockers=sorted(set(raw['blockers']+analysis['blockers']))
    _deadline_check(deadline)
    return {'schema':'trasporto-acceptance-report-v1','evidence_scope':'fixture',
        'binding_digest':digest(binding),'policy_digest':policy['policy_digest'],'inventory_digest':policy['inventory_digest'],
        'proof_digests':[historical.plan_digest,historical.journal_digest,registry_digest,*evidence.source.selected],
        'required_check_ids':analysis['required_check_ids'],'hard_interval':analysis['hard_interval'],
        'hard_complete':analysis['hard_window_covered'] and not blockers,'soft_interval':analysis['soft_interval'],
        'soft_complete':analysis['soft_window_covered'] and not blockers,'blockers':blockers,**copy.deepcopy(FLAGS)}
