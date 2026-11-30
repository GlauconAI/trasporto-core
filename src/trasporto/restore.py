"""Finite pure planning and fully verified fresh unready offline staging."""
import copy,hashlib,os,stat,time
from pathlib import Path
from .integrity import SafeError,canonical,digest,json_copy,_deadline_check,iter_deadline,fields,relative,safe_path,contains,overlaps,read_json
from .layers import validate,verify_transfer_inputs,verify_physical_transfer,AgeBackend,_unique,_key
from .transport import _metadata,OwnedTree,unseal_file
from .capture import validate_capture_profile,_inventory_contract,validate as cvalidate,verify_capture_set
from .coverage import reconcile_layers
from .inventory import physical_identity
from .quarantine import _directory_sync
from .archive import _publish

COMPONENTS=('ciphertext','plaintext_chunks','assembled_payloads','restored_outputs','audit_restore','git_objects_and_indexes','provider_scratch','key_and_metadata','reserve')
def compute_peak_space(stages, *, deployment_lower_bound_bytes, _deadline=None):
    _deadline_check(_deadline)
    if type(deployment_lower_bound_bytes) is not int or not 1<=deployment_lower_bound_bytes<=2**63-1 or type(stages) is not list or not 0<len(stages)<=64:raise SafeError('invalid-schema')
    grouped={}
    for s in iter_deadline(stages,_deadline):
        validate('Space',s,_deadline=_deadline);fs=s['filesystem_identity_digest'];total=sum(s[k] for k in iter_deadline(COMPONENTS,_deadline))
        if total>2**63-1:raise SafeError('budget-exceeded')
        if fs not in grouped:grouped[fs]={'filesystem_identity_digest':fs,'peak_bytes':0,'observed_owned_bytes':s['observed_owned_bytes'],'required_additional_free_bytes':0,'observed_free_bytes':s['observed_free_bytes'],'deployment_lower_bound_bytes':deployment_lower_bound_bytes}
        r=grouped[fs]
        if (r['observed_owned_bytes'],r['observed_free_bytes'])!=(s['observed_owned_bytes'],s['observed_free_bytes']):raise SafeError('binding-mismatch')
        r['peak_bytes']=max(r['peak_bytes'],total);r['required_additional_free_bytes']=max(r['peak_bytes'],deployment_lower_bound_bytes)
    records=[grouped[k] for k in iter_deadline(sorted(grouped),_deadline)];result={'peak_bytes':max(r['peak_bytes'] for r in iter_deadline(records,_deadline)),'required_free_bytes':max(r['required_additional_free_bytes'] for r in iter_deadline(records,_deadline)),'per_filesystem':records};validate('Peak',result,_deadline=_deadline);return result

def _target_paths(profile,policy):
    for name in ('input_root','output_root','scratch_parent'):safe_path(policy[name])
    roots=[r['source_path'] for r in profile['source']['roots']];protected=[*roots,*policy['forbidden_roots']]
    paths=[policy[k] for k in ('input_root','output_root','scratch_parent')]
    if any(overlaps(p,q) for i,p in enumerate(paths) for q in paths[i+1:]) or any(overlaps(p,q) for p in paths for q in protected):raise SafeError('path-unsafe')
    mapping=_unique(policy['root_map'],lambda m:m['root_id'])
    if set(mapping)!={r['id'] for r in profile['source']['roots']}:raise SafeError('coverage-conflict')
    aliases=[]
    for m in mapping.values():
        relative(m['staging_relative']);p=safe_path(policy['output_root'])/m['staging_relative']
        if m['staging_relative'].split('/')[0]=='_audit' or any(overlaps(p,q) for q in aliases):raise SafeError('path-unsafe')
        aliases.append(p)
    return mapping

def _space_minimum(joined,policy):
    b=policy['budgets'];plain=sum(p['file']['bytes'] for p in joined['payloads']);cipher=sum(s['ciphertext']['bytes'] for p in joined['payloads'] for s in p['shards']);outputs=sum(e['bytes'] for l in joined['ordered_layers'] for e in l['entries']);git=b['max_scratch_bytes'] if any(l['kind']=='git-base' for l in joined['ordered_layers']) else 0
    # Conservatively allocate complete plaintext/chunks/output/provider capacity
    # on EACH involved filesystem. No cross-device surplus can mask shortage.
    minimum={'ciphertext':cipher,'plaintext_chunks':plain,'assembled_payloads':plain,'restored_outputs':outputs,'audit_restore':0,'git_objects_and_indexes':git,'provider_scratch':b['max_scratch_bytes'],'key_and_metadata':4096+8*1024*1024,'reserve':65536}
    for fs in {s['filesystem_identity_digest'] for s in policy['space_stages']}:
        if not any(all(s[k]>=v for k,v in minimum.items()) for s in policy['space_stages'] if s['filesystem_identity_digest']==fs):raise SafeError('budget-exceeded')
    return minimum

def plan_restore(profile, manifest, *, inventory, policy):
    profile=validate_capture_profile(profile);cvalidate('Inventory',inventory);validate('Policy',policy);validate('RestoreInput',manifest);_inventory_contract(profile,inventory);mapping=_target_paths(profile,policy)
    if policy['binding']!=inventory['binding']:raise SafeError('binding-mismatch')
    from .layers import validate_inventory_extension
    sup=manifest['source_supplement']['document']
    if sup['inventory_digest']!=digest(inventory) or sup['profile_digest']!=digest(profile) or sup['inventory']!=inventory or sup['profile']!=profile:raise SafeError('binding-mismatch')
    validate_inventory_extension(profile,inventory,base_profile=sup['base_profile'],base_inventory=sup['base_inventory'])
    if set(_unique(sup['root_metadata'],lambda r:r['root_id']))!={r['id'] for r in inventory['roots']}:raise SafeError('coverage-conflict')
    joined=verify_transfer_inputs(manifest,policy=policy);version=profile['source']['openclaw_version'];blockers=[]
    if version not in policy['allowed_releases']:blockers.append('profile-version-unaccepted')
    if version=='2026.10.9' and not any(r['sha256'] in policy['accepted_compatibility_digests'] for r in profile['compatibility_receipts']):blockers.append('profile-version-unaccepted')
    from .capture import _time
    if _time(policy['expires_at'])<=_time(policy['now']):raise SafeError('binding-mismatch')
    for interval in [inventory['observed'],manifest['transfer']['interval']]:
        if _time(interval['start'])>_time(interval['end']) or (_time(policy['now'])-_time(interval['end'])).total_seconds()>policy['budgets']['max_age_seconds'] or (_time(interval['end'])-_time(policy['now'])).total_seconds()>policy['budgets']['max_clock_skew_seconds']:raise SafeError('binding-mismatch')
    linkentries={_key(e['key']):e for l in joined['ordered_layers'] if l['kind']=='external-links' for e in l['entries'] if e['kind']=='symlink'};available=_unique(policy['external_links'],lambda v:_key(v['key']))
    if set(linkentries)!=set(available):raise SafeError('coverage-conflict')
    for key,e in linkentries.items():
        v=available[key]
        if v['target_digest']!=digest(e['link_target']) or v['kind']!=('absolute-external' if e['link_target'].startswith('/') else 'relative-internal') or e['bytes']!=len(e['link_target'].encode('utf-8')):raise SafeError('binding-mismatch')
    cs=manifest['capture_set']['document'];dbs={d['database_id']:d for d in inventory['databases']}
    if {d['database_id'] for d in joined['databases']}!=set(dbs):raise SafeError('coverage-conflict')
    for e in joined['databases']:
        db=dbs[e['database_id']]
        if (e['restore'],e['database_type'],e['provider_id'],e['schema_contract_digest'])!=(db['key'],db['database_type'],db['provider_id'],db['schema_contract_digest']):raise SafeError('binding-mismatch')
    # Reconcile with accepted S04 semantics without mutating its immutable set.
    cp={'schema':'trasporto-capture-policy-v1','binding':policy['binding'],'now':policy['now'],'expires_at':policy['expires_at'],'allowed_releases':policy['allowed_releases'],'accepted_compatibility_digests':policy['accepted_compatibility_digests'],'accepted_capability_digests':policy['accepted_capability_digests'],'approved_amendment_digest':policy['approved_amendment_digest'],'execution_scope':'generated-only','budgets':_native_budgets(policy['budgets']),'output_root':policy['output_root'],'audit_root':str(safe_path(policy['scratch_parent'])/'unused-audit'),'forbidden_roots':policy['forbidden_roots'],'coverage_scope':'restore-complete'}
    coverage=reconcile_layers(inventory,joined['ordered_layers'],policy=cp);blockers+=coverage['blockers']
    if any(m['staging_relative']!=m['root_id'] for m in mapping.values()) and manifest['git_specs']:blockers.append('unsupported-git-root-map')
    from .git_restore import validate_git_specs
    validate_git_specs(manifest['git_specs'],staging=policy['output_root'],policy=policy)
    _space_minimum(joined,policy);peak=compute_peak_space(policy['space_stages'],deployment_lower_bound_bytes=policy['deployment_lower_bound_bytes'])
    if any(r['observed_free_bytes']<r['required_additional_free_bytes'] for r in peak['per_filesystem']):blockers.append('space-insufficient')
    actions=[]
    def add(kind,subject):actions.append({'sequence':len(actions),'kind':kind,'subject_id':subject})
    for p in joined['payloads']:
        for s in p['shards']:add('unseal',s['shard_id'])
        add('assemble',p['payload_id'])
    for l in joined['ordered_layers']:
        if l['kind']=='non-db-semantic':add('semantic-base',l['layer_id'])
    for e in joined['databases']:add('native-db',e['database_id'])
    if policy['projection']=='clear-cache-v1':add('quarantine-projection','cache-clear')
    for s in manifest['git_specs']:
        for k in ('git-base','git-index','git-worktree'):add(k,s['repository_id'])
    for l in joined['ordered_layers']:
        if l['kind']=='non-db-delta':add('delta',l['layer_id'])
        elif l['kind']=='external-links':add('external-link',l['layer_id'])
    add('readback','all-content')
    result={'schema':'trasporto-restore-plan-v1','binding':policy['binding'],'inputs':{'profile':profile,'manifest':manifest,'inventory':inventory,'policy':policy},'profile_digest':digest(profile),'manifest_digest':digest(manifest),'inventory_digest':digest(inventory),'policy_digest':digest(policy),'actions':actions,'peak_bytes':peak['peak_bytes'],'required_free_bytes':peak['required_free_bytes'],'blockers':sorted(set(blockers)),'executed':False,'activation_allowed':False,'writers_started':[]};validate('Plan',result);return copy.deepcopy(result)

def verify_restore_plan(plan, *, trusted_digest, _deadline=None, _supervisor_budgets=None, _capture_policy=None, _guard_inputs=None, _protected_roots=()):
    if _deadline is not None:
        validate('Plan',plan,_deadline=_deadline)
        if digest(plan,_deadline=_deadline)!=trusted_digest:raise SafeError('binding-mismatch')
        _verify_raw_restore_bounded(plan,trusted_digest,deadline=_deadline,supervisor_budgets=_supervisor_budgets,capture_policy=_capture_policy,guard_inputs=_guard_inputs,protected_roots=_protected_roots)
        return json_copy(plan,_deadline=_deadline)
    validate('Plan',plan)
    if digest(plan)!=trusted_digest:raise SafeError('binding-mismatch')
    i=plan['inputs'];again=plan_restore(i['profile'],i['manifest'],inventory=i['inventory'],policy=i['policy'])
    if again!=plan:raise SafeError('binding-mismatch')
    return copy.deepcopy(plan)

def _verify_raw_restore_worker(request_path,deadline):
    # Fixed complete accepted verifier and guard validator, no JSON dispatch.
    from .operator import _inputs
    from .s06_validation import _protocol_json
    _deadline_check(deadline);request=_protocol_json(request_path,_deadline=deadline)
    fields(request,('plan','trusted_digest','guard','deadline'))
    if request['deadline']!=deadline:raise SafeError('binding-mismatch')
    _deadline_check(deadline)
    try:
        if request['guard'] is not None:_inputs(request['guard'])
        _deadline_check(deadline);verified=verify_restore_plan(request['plan'],trusted_digest=request['trusted_digest']);_deadline_check(deadline)
        print(canonical({'ok':True,'plan_digest':digest(verified,_deadline=deadline),'request_digest':digest(request,_deadline=deadline)},_deadline=deadline).decode())
    except SafeError as exc:
        if time.monotonic()<deadline:print(canonical({'ok':False,'error':str(exc),'request_digest':digest(request,_deadline=deadline)},_deadline=deadline).decode())
        else:raise SystemExit(1)


def _verify_raw_restore_bounded(plan,trusted_digest,*,deadline,supervisor_budgets,capture_policy,guard_inputs,protected_roots=()):
    import sys,tempfile
    from .s06_validation import _caps,_fixed_identity,_verification_parent,_protocol_json
    from .capture_backends import run_bounded
    from .quarantine import _worker_environment
    from .relocation import _work_bound
    _deadline_check(deadline)
    if supervisor_budgets is None:raise SafeError('invalid-schema')
    b=_caps(supervisor_budgets,deadline=deadline,capture_policy=capture_policy,restore_budget=plan['inputs']['policy']['budgets'])
    request={'plan':plan,'trusted_digest':trusted_digest,'guard':guard_inputs,'deadline':deadline};_work_bound(request,supervisor_budgets,deadline);data=canonical(request,_deadline=deadline)+b'\n'
    if len(data)>min(8*1024*1024,b['max_memory_bytes']//4,b['max_scratch_bytes']//2,b['max_source_bytes'],b['max_artifact_bytes']):raise SafeError('budget-exceeded')
    identity=_fixed_identity(deadline);parent=_verification_parent([*plan['inputs']['policy']['forbidden_roots'],plan['inputs']['policy']['output_root'],*[r['source_path'] for r in iter_deadline(plan['inputs']['inventory']['roots'],deadline)],*protected_roots],deadline)
    _deadline_check(deadline);tree=OwnedTree(parent,prefix='.trasporto-s06-raw-',deadline=deadline)
    primary=None
    try:
        _deadline_check(deadline);file=tree.write('request.json',data);_deadline_check(deadline)
        program="import sys;sys.path.insert(0,sys.argv[1]);from trasporto.restore import _verify_raw_restore_worker;_verify_raw_restore_worker(sys.argv[2],float(sys.argv[3]))"
        argv=[str(Path(sys.executable).resolve()),'-I','-B','-c',program,str(Path(__file__).resolve().parent.parent),str(file),str(deadline)]
        output=tree.root/'stdout';run_bounded(argv,output,environment=_worker_environment(tree.root),cwd=tree.root,budgets=b,scratch_root=tree.root,owned_ledger=tree,deadline=deadline)
        _deadline_check(deadline);result=_protocol_json(output,max_bytes=4096,_deadline=deadline)
        request_digest=digest(request,_deadline=deadline)
        if type(result) is dict and set(result)=={'ok','error','request_digest'} and result['ok'] is False and result['request_digest']==request_digest and type(result['error']) is str and 0<len(result['error'])<=512:raise SafeError(result['error'])
        if result!={'ok':True,'plan_digest':trusted_digest,'request_digest':request_digest}:raise SafeError('backend-refused')
        if _fixed_identity(deadline)!=identity:raise SafeError('source-drift')
    except BaseException as exc:
        primary=exc
        raise
    finally:
        try:tree.cleanup(deadline=deadline)
        except SafeError as cleanup:
            if isinstance(primary,SafeError) and str(primary)=='budget-exceeded' and str(cleanup)=='cleanup-unknown':
                raise SafeError('budget-exceeded;cleanup-unknown;owned-retained') from cleanup
            raise


def _native_budgets(b,*,deadline=None):
    _deadline_check(deadline)
    result={k:b[k] for k in ('busy_timeout_ms','pages_per_step','max_steps','max_page_work','max_database_pages','max_entries','max_depth','max_rows','max_row_bytes','max_memory_bytes','max_scratch_bytes','max_age_seconds','max_clock_skew_seconds')}
    result.update(deadline_seconds=b['total_seconds'],max_source_bytes=b['max_plaintext_bytes'],max_artifact_bytes=b['max_payload_bytes'],max_command_bytes=b['max_command_stdout'],max_wal_growth_bytes=0)
    if deadline is None:cvalidate('Budget',result)
    else:
        from .relocation import _node
        from .layers import _resolve
        from . import capture
        _node(_resolve(capture._DEFS['Budget'],domain='capture',deadline=deadline),result,deadline=deadline)
    _deadline_check(deadline);return result

class RestoreExecutionContext:
    """Constructor-only authenticated currentness/floor/space/namespace contract."""
    def __init__(self,*,capture_context,expected_floor_policy,free_space_reader,namespace_guard,capture_policy):
        from .capture import CaptureExecutionContext
        fields(expected_floor_policy,('schema','deployment_lower_bound_bytes'))
        if expected_floor_policy['schema']!='trasporto-deployment-floor-v1' or type(expected_floor_policy['deployment_lower_bound_bytes']) is not int or expected_floor_policy['deployment_lower_bound_bytes']<1 or type(capture_context) is not CaptureExecutionContext or not callable(free_space_reader) or not callable(namespace_guard):raise SafeError('capability-unaccepted')
        cvalidate('Policy',capture_policy)
        if capture_policy['binding']!=capture_context.binding:raise SafeError('binding-mismatch')
        self.capture_policy=copy.deepcopy(capture_policy);self.capture=capture_context;self.floor=copy.deepcopy(expected_floor_policy);self.free=free_space_reader;self.namespace=namespace_guard
    def check(self,plan,phase,capture_policy,*,deadline=None):
        p=plan['inputs']['policy']
        if p['deployment_floor_policy_digest']!=digest(self.floor) or p['deployment_lower_bound_bytes']<self.floor['deployment_lower_bound_bytes']:raise SafeError('binding-mismatch')
        if plan['binding']!=self.capture.binding:raise SafeError('binding-mismatch')
        from .layers import check_packet
        check_packet(plan['binding'],deadline=deadline);self.capture.check_current(plan['binding'],phase,capture_policy);self.namespace(safe_path(p['output_root']).parent,None,phase)
        peak=compute_peak_space(p['space_stages'],deployment_lower_bound_bytes=p['deployment_lower_bound_bytes'])
        actual_fs={digest({'device':safe_path(path).stat().st_dev}) for path in (p['input_root'],safe_path(p['output_root']).parent,p['scratch_parent'])}
        if actual_fs!={r['filesystem_identity_digest'] for r in peak['per_filesystem']}:raise SafeError('budget-exceeded')
        observed=self.free()
        if type(observed) is not dict or set(observed)!={r['filesystem_identity_digest'] for r in peak['per_filesystem']}:raise SafeError('budget-exceeded')
        for r in peak['per_filesystem']:
            free=observed[r['filesystem_identity_digest']]
            if type(free) is not int or free<r['required_additional_free_bytes']:raise SafeError('budget-exceeded')

class _RestoreRun:
    def __init__(self,plan,execution,tree,deadline):
        self.plan=plan;self.policy=plan['inputs']['policy'];self.inputs=plan['inputs'];self.inventory=self.inputs['inventory'];self.tree=tree;self.execution=execution;self.budgets=_native_budgets(self.policy['budgets']);self.deadline=deadline;self.payload_root=tree.mkdir('payloads');self.runtime=tree.root/'runtime';self.output_root=tree.mkdir('provider');self.protected_roots=[r['source_path'] for r in self.inventory['roots']]+self.policy['forbidden_roots'];self.release=self.inputs['profile']['source']['openclaw_version'];self.mapping={m['root_id']:m['staging_relative'] for m in self.policy['root_map']};self.receipts=[];self.projections=[];self.target_tool_proofs={}
        for n in ('receipts','home','tmp'):tree.mkdir('provider/'+n)
        for n in ('config','state','cache'):tree.mkdir('provider/home/'+n)
    def tick(self):
        if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
        self.tree.check()
    def remaining_budgets(self):
        self.tick();remaining=self.deadline-time.monotonic()
        if remaining<1:raise SafeError('budget-exceeded')
        return dict(self.budgets,deadline_seconds=max(1,int(remaining)))
    def database(self,id):return next(d for d in self.inventory['databases'] if d['database_id']==id)
    def native_verification(self,id):return next(d['document'] for d in self.inputs['manifest']['native_verifications'] if d['document']['database_id']==id)
    def capability(self,provider):return next(c for c in self.capture_plan['inputs']['capabilities'] if c['provider_id']==provider)
    def fixed_restore_environment(self,runtime):
        root=self.output_root;state=root/'isolated-state'
        return {'HOME':str(root/'home'),'OPENCLAW_HOME':str(root/'home'),'OPENCLAW_STATE_DIR':str(state),'OPENCLAW_CONFIG_PATH':str(state/'no-config.json'),'XDG_CONFIG_HOME':str(root/'home/config'),'XDG_STATE_HOME':str(root/'home/state'),'XDG_CACHE_HOME':str(root/'home/cache'),'TMPDIR':str(root/'tmp'),'PATH':str(Path(runtime).parent)+os.pathsep+os.defpath,'LANG':'C.UTF-8','TZ':'UTC'}
    def file(self,path):
        self.tree.register(Path(path));return {'path':Path(path).relative_to(self.output_root).as_posix(),**_metadata(path,self.budgets['max_artifact_bytes'],deadline=self.deadline)}
    def target(self,key):
        relative(key['path']);raw=self.runtime/self.mapping[key['root_id']]/key['path'];path=safe_path(raw.parent)/raw.name
        if not contains(self.runtime,path.parent) or path==self.runtime:raise SafeError('path-unsafe')
        return path
    def boundary(self,phase):
        self.tick();self.execution.check(self.plan,phase,self.capture_plan['inputs']['policy'],deadline=self.deadline);self.tree.assert_exact();self.tick()


def _copy_payload(run,entry):
    path=run.target(entry['key']);rel=path.relative_to(run.tree.root).as_posix()
    if entry['kind']=='directory':run.tree.mkdir(rel);return
    if entry['kind']!='file' or entry['database_id'] is not None:raise SafeError('unknown-database')
    source=run.payload_root/entry['payload_path'];metadata=_metadata(source,run.budgets['max_artifact_bytes'],deadline=run.deadline)
    if metadata!={'bytes':entry['bytes'],'sha256':entry['sha256']}:raise SafeError('verification-failed')
    with os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
        if stream.read(16)==b'SQLite format 3\x00':raise SafeError('unknown-database')
    if path.parent!=run.tree.root:run.tree.mkdir(path.parent.relative_to(run.tree.root).as_posix())
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);run.tree.register(path)
    with os.fdopen(fd,'wb') as out,os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW),'rb') as src:
        for block in iter(lambda:src.read(65536),b''):run.tick();out.write(block)
        out.flush();os.fsync(out.fileno())
    if _metadata(path,run.budgets['max_artifact_bytes'],deadline=run.deadline)!=metadata:raise SafeError('verification-failed')

def _unseal_all(run,age):
    p=run.policy;manifest=run.inputs['manifest'];joined=verify_physical_transfer(manifest,policy=p,deadline=run.deadline)
    if type(age) is not AgeBackend or age.identity is None or age.recipient_digest!=p['recipient_digest']:raise SafeError('capability-unaccepted')
    # Pin original key; use the original read-only identity, never remove it.
    keybefore=_metadata(age.identity,4096,deadline=run.deadline);keyidentity=OwnedTree.identity(age.identity)
    for payload in joined['payloads']:
        f=payload['file'];destination=run.payload_root/f['path'];run.tree.mkdir(destination.parent.relative_to(run.tree.root).as_posix())
        fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);run.tree.register(destination)
        with os.fdopen(fd,'wb') as out:
            for shard in payload['shards']:
                run.tick();run.execution.check(run.plan,'unseal-shard',run.execution.capture_policy,deadline=run.deadline);chunk=run.tree.root/'chunk';age.check_identity()
                unseal_file(safe_path(p['input_root'])/shard['ciphertext']['path'],chunk,executable=age.executable,identity=age.identity,receipt=shard['receipt'],trusted_receipt_digest=next(r['digest'] for r in p['trusted_receipts'] if r['shard_id']==shard['shard_id']),expected_operation=run.plan['binding']['operation_id'],expected_generation=run.plan['binding']['generation_id'],expected_plan_digest=manifest['transfer']['capture_plan_digest'],max_input_bytes=p['budgets']['max_payload_bytes'],max_output_bytes=max(1,shard['plaintext']['bytes']),timeout=min(p['budgets']['command_seconds'],max(.001,run.deadline-time.monotonic())),environment=age.environment,resource_budget=run.remaining_budgets())
                run.tree.register(chunk)
                with os.fdopen(os.open(chunk,os.O_RDONLY|os.O_NOFOLLOW),'rb') as src:
                    for block in iter(lambda:src.read(65536),b''):run.tick();out.write(block)
                run.tree.entries.pop(chunk);chunk.unlink()
            out.flush();os.fsync(out.fileno())
        if _metadata(destination,p['budgets']['max_payload_bytes'],deadline=run.deadline)!={k:f[k] for k in ('bytes','sha256')}:raise SafeError('verification-failed')
    if OwnedTree.identity(age.identity)!=keyidentity or _metadata(age.identity,4096,deadline=run.deadline)!=keybefore:raise SafeError('source-drift')
    # All complete plaintext bytes above verified before the first runtime write.
    for name in ('capture_set','source_supplement','native_generation','coverage'):
        d=manifest[name]
        if read_json(run.payload_root/d['file']['path'])!=d['document']:raise SafeError('binding-mismatch')
    for d in manifest['layers']+manifest['native_verifications']:
        if read_json(run.payload_root/d['file']['path'])!=d['document']:raise SafeError('binding-mismatch')
    from .git_restore import _path
    for layer in joined['ordered_layers']:
        if layer['kind'] not in ('non-db-semantic','non-db-delta'):continue
        for entry in layer['entries']:
            _path(entry['key']['path'])
            if entry['kind']!='file':continue
            with os.fdopen(os.open(run.payload_root/entry['payload_path'],os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
                if stream.read(16)==b'SQLite format 3\x00':raise SafeError('unknown-database')
    run.capture_plan=read_json(run.payload_root/'capture-plan.json');run.boundary('after-all-plaintext')
    # Keep immutable S04 verification/raw policy intact. Reuse the one fixed
    # pure verifier under the existing remaining-budget process supervisor.
    from .layers import _capture_source
    _capture_source({'root':str(run.payload_root),'manifest':manifest['capture_set']['document'],'trusted_sha256':p['trusted_capture_set_sha256']},{'binding':p['binding'],'capture_policy':run.capture_plan['inputs']['policy'],'output_root':p['output_root']},deadline=min(run.deadline,time.monotonic()+p['budgets']['command_seconds']),supervisor_budgets=run.remaining_budgets())
    return joined

def _apply_delta(run,entry):
    if entry['kind']!='file' or entry['database_id'] is not None:raise SafeError('unknown-database')
    from .git_restore import _path
    _path(entry['key']['path']);target=run.target(entry['key']);run.tick();identity=OwnedTree.identity(target)
    if target not in run.tree.entries or _metadata(target,run.budgets['max_artifact_bytes'],deadline=run.deadline)['sha256']!=entry['base_entry_sha256']:raise SafeError('binding-mismatch')
    source=run.payload_root/entry['payload_path']
    if _metadata(source,run.budgets['max_artifact_bytes'],deadline=run.deadline)!={'bytes':entry['bytes'],'sha256':entry['sha256']}:raise SafeError('verification-failed')
    with os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
        if stream.read(16)==b'SQLite format 3\x00':raise SafeError('unknown-database')
    replacement=run.tree.copy_file('delta-replacement',source,limit=run.budgets['max_artifact_bytes'],deadline=run.deadline)
    if OwnedTree.identity(target)!=identity:raise SafeError('source-drift')
    os.replace(replacement,target);run.tree.entries.pop(replacement);run.tree.entries.pop(target);run.tree.register(target);_directory_sync(target.parent)

def _link_vector(entry,root):
    target=entry['link_target'];kind='absolute-external' if target.startswith('/') else 'relative-internal'
    if kind=='relative-internal':
        path=Path(os.path.normpath(str(root/entry['key']['path']))).parent/target
        path=Path(os.path.normpath(str(path)))
        if not contains(root,path):raise SafeError('path-unsafe')
    else:path=safe_path(target)
    # lstat only; target content is never opened, followed, copied or flattened.
    try:s=path.lstat();observation={'exists':True,'kind':stat.S_IFMT(s.st_mode)}
    except FileNotFoundError:observation={'exists':False,'kind':None}
    return {'key':entry['key'],'target_digest':digest(target),'kind':kind,'available':observation['exists'],'observation_digest':digest(observation)}

def _materialize_link(run,entry):
    if entry['kind']=='directory' and entry['authority']=='external-link':run.tree.mkdir(run.target(entry['key']).relative_to(run.tree.root).as_posix());return None
    if entry['kind']!='symlink' or entry['authority']!='external-link' or entry['database_id'] is not None:raise SafeError('path-unsafe')
    relative(entry['key']['path']);path=run.target(entry['key']);root=run.runtime/run.mapping[entry['key']['root_id']];vector=_link_vector(entry,root)
    expected=next((v for v in run.policy['external_links'] if v['key']==entry['key']),None)
    if expected!=vector:raise SafeError('binding-mismatch')
    run.tree.mkdir(path.parent.relative_to(run.tree.root).as_posix());os.symlink(entry['link_target'],path);run.tree.register(path)
    if os.readlink(path)!=entry['link_target']:_directory_sync(path.parent);raise SafeError('verification-failed')
    return vector

def restore_layers(plan, *, trusted_plan_digest, backends):
    from .capture_backends import OfficialCaptureBackend,readback_database
    from .quarantine import QuarantineCaptureBackend,restore_raw,describe
    from .git_restore import GitBackend,restore_repositories
    begun=time.monotonic();plan=verify_restore_plan(plan,trusted_digest=trusted_plan_digest)
    if plan['blockers']:raise SafeError('restore-blocked')
    required={'execution_context','age-native-v1'}|{e['provider_id'] for e in plan['inputs']['manifest']['native_generation']['document']['entries']}
    if plan['inputs']['manifest']['git_specs']:required.add('git-local-v1')
    if type(backends) is not dict or set(backends)!=required or type(backends['execution_context']) is not RestoreExecutionContext:raise SafeError('capability-unaccepted')
    for provider,cls in [('official-openclaw-v1',OfficialCaptureBackend),('trasporto-quarantine-sqlite-v1',QuarantineCaptureBackend),('git-local-v1',GitBackend),('age-native-v1',AgeBackend)]:
        if provider in backends and type(backends[provider]) is not cls:raise SafeError('capability-unaccepted')
        if provider in backends and provider in ('official-openclaw-v1','trasporto-quarantine-sqlite-v1') and backends[provider].release!=plan['inputs']['profile']['source']['openclaw_version']:raise SafeError('capability-unaccepted')
    p=plan['inputs']['policy'];output=safe_path(p['output_root']);scratch=safe_path(p['scratch_parent']);ctx=backends['execution_context'];manifest=plan['inputs']['manifest'];deadline=begun+p['budgets']['total_seconds']
    # Current policy is supplied as exact raw capture plan only after decryption;
    # trusted capture policy anchor is constructor-bound with the source context.
    capture_policy=getattr(ctx,'capture_policy',None)
    if capture_policy is None:raise SafeError('capability-unaccepted')
    age=backends['age-native-v1']
    if age.identity is None or any(overlaps(age.identity,p[k]) for k in ('input_root','output_root','scratch_parent')):raise SafeError('path-unsafe')
    ctx.check(plan,'before-any-write',capture_policy,deadline=deadline)
    for provider in ('age-native-v1','git-local-v1','official-openclaw-v1'):
        if provider in backends:backends[provider].check_identity()
    verify_physical_transfer(manifest,policy=p,deadline=deadline)
    if output.exists() or not output.parent.is_dir() or not scratch.is_dir() or output.parent.stat().st_dev!=scratch.stat().st_dev:raise SafeError('path-unsafe')
    for parent in (output.parent,scratch):
        info=parent.stat()
        if info.st_uid!=os.getuid() or info.st_mode&0o022:raise SafeError('path-unsafe')
    tree=OwnedTree(scratch,prefix='.trasporto-restore-');run=_RestoreRun(plan,ctx,tree,deadline);published=False;directory_pins=[];start=ctx.capture.clock()
    try:
        joined=_unseal_all(run,backends['age-native-v1']);entries=[]
        if 'official-openclaw-v1' in backends:
            run.boundary('before-target-native-capability');backends['official-openclaw-v1'].check_restore_capability(run.capability('official-openclaw-v1'),run);tree.adopt()
        if run.capture_plan['inputs']['policy']!=capture_policy:raise SafeError('binding-mismatch')
        for layer in joined['ordered_layers']:
            if layer['kind']=='non-db-semantic':
                run.boundary('before-semantic')
                for e in layer['entries']:_copy_payload(run,e);entries.append(e)
        for e in joined['databases']:
            run.boundary('before-native-'+e['database_id']);target=run.target(e['restore']);tree.mkdir(target.parent.relative_to(tree.root).as_posix());db=run.database(e['database_id'])
            if e['provider_id']=='official-openclaw-v1':result=backends[e['provider_id']].restore_database(e,target,run)
            else:
                receipt={'schema':'trasporto-quarantine-artifact-description-v1','artifact':{k:e['artifact'][k] for k in ('bytes','sha256')},'readback':run.native_verification(e['database_id'])['readback']};result=restore_raw(run.payload_root/e['artifact']['path'],target,receipt,budgets=run.remaining_budgets())
            tree.register(target);tree.adopt();run.receipts.append({'database_id':e['database_id'],'readback':result['readback']});run.boundary('after-native-'+e['database_id'])
        if p['projection']=='clear-cache-v1':
            import trasporto.quarantine as qmodule
            audit=tree.mkdir('runtime/_audit')
            for e in joined['databases']:
                if e['database_type']!='quarantine-schema2':continue
                target=run.target(e['restore']);raw=audit/(e['database_id']+'-raw.sqlite');oldidentity=OwnedTree.identity(target);run.boundary('before-target-projection')
                if OwnedTree.identity(target)!=oldidentity:raise SafeError('source-drift')
                os.rename(target,raw);tree.entries.pop(target);tree.register(raw);_directory_sync(raw.parent)
                provider=backends[e['provider_id']];provider.projection_receipt_root=audit
                context={'schema':'trasporto-projection-context-v1','binding':plan['binding'],'raw_generation_sha256':manifest['capture_set']['document']['native_generation']['sha256'],'raw_artifact':e['artifact'],'raw_restore':{'path':raw.relative_to(run.runtime).as_posix(),**_metadata(raw,run.budgets['max_artifact_bytes'],deadline=run.deadline)},'provider_id':provider.provider_id,'schema_contract_digest':e['schema_contract_digest'],'provider_policy_digest':manifest['capture_set']['document']['provider_policy_digest'],'transform_id':'trasporto-quarantine-runtime-projection-v1','transform_code_sha256':_metadata(Path(qmodule.__file__).resolve(),8*1024*1024,deadline=run.deadline)['sha256'],'transform_policy_digest':digest({'schema':'trasporto-quarantine-clear-cache-policy-v1','statement':'DELETE FROM agent_integrity_verifications','amendment_digest':p['approved_amendment_digest']}),'target_identity_digest':plan['binding']['target_identity_digest'],'formal_roots_digest':run.inputs['profile']['target']['formal_roots_digest'],'physical_database_identity_digest':physical_identity(raw),'observed':{'start':run.execution.capture.clock(),'end':run.execution.capture.clock()}}
                provider.projection_context=ProjectionExecutionContext(capture_context=run.execution.capture,capture_policy=run.capture_plan['inputs']['policy'],expected_context=context,budgets=run.remaining_budgets(),deadline=run.deadline)
                projection=project_quarantine(raw,target,context=context,backend=provider);tree.register(target);tree.adopt();run.projections.append({'entry':e,'raw_relative':raw.relative_to(run.runtime).as_posix(),'context':context,'projection':projection,'provider':provider});run.boundary('after-target-projection')

        gitreceipt=None
        if manifest['git_specs']:
            git=backends['git-local-v1'];git.payload_root=run.payload_root;git.restore_policy=p;git.deadline=run.deadline;git.watch_root=tree.root;run.boundary('before-git');gitreceipt=restore_repositories(manifest['git_specs'],staging=run.runtime,backend=git);tree.adopt();run.boundary('after-git')
        for layer in joined['ordered_layers']:
            if layer['kind']=='non-db-delta':
                run.boundary('before-delta')
                for e in layer['entries']:_apply_delta(run,e)
            elif layer['kind']=='external-links':
                run.boundary('before-links')
                for e in layer['entries']:_materialize_link(run,e)
        # Full independent native readback after every other layer has finished.
        final_native={}
        for e in joined['databases']:
            run.boundary('final-native-'+e['database_id']);path=run.target(e['restore']);db=run.database(e['database_id'])
            actual=describe(path,budgets=run.remaining_budgets())['readback'] if db['database_type']=='quarantine-schema2' else readback_database(path,db,budgets=run.remaining_budgets(),scratch_root=run.output_root)
            if db['database_type']=='quarantine-schema2' and p['projection']=='clear-cache-v1':
                projection=next(r for r in run.projections if r['entry']['database_id']==e['database_id']);context=dict(projection['context'],physical_database_identity_digest=physical_identity(path));verify_projection_readback(run.runtime/projection['raw_relative'],path,context=context,backend=projection['provider'])
            elif actual!=run.native_verification(e['database_id'])['readback']:raise SafeError('verification-failed')
            final_native[e['database_id']]=actual
        native_files,git_files=_write_staging_audit(run,final_native,gitreceipt,trusted_plan_digest)
        _sync_runtime(run)
        allentries={_key(e['key']):e for l in joined['ordered_layers'] for e in l['entries']};pinned=[]
        try:
            for key,e in sorted(allentries.items()):
                run.tick();path=run.target(e['key']);info=path.lstat()
                if e['kind']=='file':
                    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW);pinned.append(fd)
                    if e['database_id'] is None and _metadata(path,run.budgets['max_artifact_bytes'],deadline=run.deadline)!={'bytes':e['bytes'],'sha256':e['sha256']}:raise SafeError('verification-failed')
                    os.fchmod(fd,e['mode']);after=os.fstat(fd)
                    if e['database_id'] is None:
                        os.lseek(fd,0,os.SEEK_SET);h=hashlib.sha256();count=0
                        while True:
                            block=os.read(fd,65536)
                            if not block:break
                            run.tick();count+=len(block);h.update(block)
                        if {'bytes':count,'sha256':h.hexdigest()}!={'bytes':e['bytes'],'sha256':e['sha256']}:raise SafeError('verification-failed')
                    if stat.S_IMODE(after.st_mode)!=e['mode'] or (info.st_dev,info.st_ino)!=(after.st_dev,after.st_ino):raise SafeError('verification-failed')
                    os.fsync(fd)
                elif e['kind']=='directory':
                    if not stat.S_ISDIR(info.st_mode):raise SafeError('verification-failed')
                elif e['kind']=='symlink':
                    if not stat.S_ISLNK(info.st_mode) or stat.S_IMODE(info.st_mode)!=e['mode'] or os.readlink(path)!=e['link_target'] or _link_vector(e,run.runtime/run.mapping[e['key']['root_id']])!=next((v for v in p['external_links'] if v['key']==e['key']),None):raise SafeError('verification-failed')
                else:raise SafeError('path-unsafe')
            for e in sorted(allentries.values(),key=lambda e:len(e['key']['path'].split('/')),reverse=True):
                if e['kind']=='directory':
                    path=run.target(e['key']);fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);directory_pins.append((e,fd,os.fstat(fd)))
            for metadata in manifest['source_supplement']['document']['root_metadata']:
                path=run.runtime/run.mapping[metadata['root_id']]
                if not path.exists():tree.mkdir(path.relative_to(tree.root).as_posix())
                fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);directory_pins.append((metadata,fd,os.fstat(fd)))
            from .git_restore import prepare_git_publication
            prepare_git_publication(manifest['git_specs'],staging=run.runtime,destination=output,backend=backends.get('git-local-v1'))
            run.boundary('before-publication');tree.assert_exact();_directory_sync(run.runtime);_directory_sync(output.parent);_publish(run.runtime,output);published=True
            for owned in list(tree.entries):
                if owned==run.runtime or run.runtime in owned.parents:tree.entries.pop(owned)
            _directory_sync(output.parent)
        finally:
            for fd in pinned:os.close(fd)
        from .git_restore import verify_git_publication
        verify_git_publication(manifest['git_specs'],destination=output,backend=backends.get('git-local-v1'))
        projection_files=_rebind_published_projections(run,output)
        run.execution.check(plan,'after-published-staging-readback',capture_policy,deadline=run.deadline)
        run.tick();apply_directory_modes(directory_pins,deadline=run.deadline)
        receipt={'schema':'trasporto-restore-receipt-v1','binding':plan['binding'],'restore_plan_digest':trusted_plan_digest,'transfer_file_sha256':p['trusted_transfer_file_sha256'],'capture_set_sha256':p['trusted_capture_set_sha256'],'inventory_digest':plan['inventory_digest'],'policy_digest':plan['policy_digest'],'output_root_identity_digest':physical_identity(output),'observed':{'start':start,'end':ctx.capture.clock()},'readback':{'required_keys':[e['key'] for e in plan['inputs']['inventory']['entries'] if e['required']],'verified_keys':[e['key'] for e in allentries.values()],'entry_digest':digest(list(allentries.values())),'native_verification_files':native_files,'git_receipt_files':git_files,'external_links':p['external_links'],'blockers':[]},'projection_receipts':projection_files,'cleanup_retained_unknown':[],'status':'offline-restore-verified','operational_ready':False,'formal_runtime_materialized':False,'activation_allowed':False,'writers_started':[]};validate('Receipt',receipt)
        # The published runtime is no longer cleanup-owned by the scratch ledger.
        for path in list(tree.entries):
            if path==run.runtime or run.runtime in path.parents:tree.entries.pop(path)
        tree.adopt();tree.cleanup(deadline=run.deadline)
        if 'git-local-v1' in backends:backends['git-local-v1'].watch_root=None
        result={'schema':'trasporto-restore-result-v1','receipt':receipt,'committed':False,'git_readback':gitreceipt,'native_readbacks':run.receipts,'target_tool_proofs':run.target_tool_proofs};validate('Result',result);return result
    except BaseException:
        if 'git-local-v1' in backends:backends['git-local-v1'].watch_root=None
        if published:raise SafeError('publication-unknown') from None
        tree.cleanup(deadline=run.deadline);raise
    finally:
        for entry,fd,initial in directory_pins:os.close(fd)

class ProjectionExecutionContext:
    """Operator/restore-selected projection anchors, never supplied by JSON."""
    def __init__(self,*,capture_context,capture_policy,expected_context,budgets,deadline=None,_supervisor_budgets=None,_restore_budget=None):
        from .capture import CaptureExecutionContext
        from .quarantine import SCHEMA_CONTRACT
        _deadline_check(deadline);validate('ProjectionContext',expected_context,_deadline=deadline)
        from .layers import validate as native_validate
        native_validate('Policy',capture_policy,_deadline=deadline,_capture=True);native_validate('Budget',budgets,_deadline=deadline,_capture=True)
        expected_transform=digest({'schema':'trasporto-quarantine-clear-cache-policy-v1','statement':'DELETE FROM agent_integrity_verifications','amendment_digest':capture_policy['approved_amendment_digest']},_deadline=deadline)
        if expected_context['transform_policy_digest']!=expected_transform or expected_context['provider_policy_digest']!=digest(capture_policy,_deadline=deadline):raise SafeError('binding-mismatch')
        if type(capture_context) is not CaptureExecutionContext or expected_context['binding']!=capture_context.binding or capture_policy['binding']!=capture_context.binding or expected_context['schema_contract_digest']!=SCHEMA_CONTRACT or expected_context['target_identity_digest']!=capture_context.binding['target_identity_digest']:raise SafeError('binding-mismatch')
        self.capture=capture_context;self.policy=json_copy(capture_policy,_deadline=deadline);self.expected=json_copy(expected_context,_deadline=deadline);self.budgets=json_copy(budgets,_deadline=deadline);self.supervisor_budgets=_supervisor_budgets;self.restore_budget=_restore_budget;self.deadline=min(time.monotonic()+budgets['deadline_seconds'],deadline) if deadline is not None else time.monotonic()+budgets['deadline_seconds']
    def remaining_budgets(self):
        remaining=int(self.deadline-time.monotonic())
        if remaining<1:raise SafeError('budget-exceeded')
        return dict(self.budgets,deadline_seconds=min(remaining,self.budgets['deadline_seconds']))
    def check(self,context,phase,*,derived=False):
        self.remaining_budgets();validate('ProjectionContext',context,_deadline=self.deadline);actual=json_copy(context,_deadline=self.deadline);expected=json_copy(self.expected,_deadline=self.deadline)
        if derived:
            for key in ('physical_database_identity_digest','observed'):actual.pop(key);expected.pop(key)
        if actual!=expected:raise SafeError('binding-mismatch')
        from .layers import check_packet
        check_packet(context['binding'],deadline=self.deadline)
        if self.supervisor_budgets is None:self.capture.check_current(context['binding'],phase,self.policy)
        else:
            from .s06_validation import _check_current
            _check_current(self.capture,context['binding'],phase,self.policy,deadline=self.deadline,budgets=self.supervisor_budgets,restore_budget=self.restore_budget)
        self.remaining_budgets();return True

def _projection_guard(backend,context,phase,*,derived=False):
    guard=getattr(backend,'projection_context',None)
    if type(guard) is not ProjectionExecutionContext:raise SafeError('capability-unaccepted')
    guard.check(context,phase,derived=derived);return guard

def verify_projection_readback(raw, projection, *, context, backend):
    from .quarantine import QuarantineCaptureBackend,describe
    from .layers import validate as native_validate
    selected=getattr(backend,'projection_context',None);deadline=selected.deadline if type(selected) is ProjectionExecutionContext else None
    validate('ProjectionContext',context,_deadline=deadline)
    if type(backend) is not QuarantineCaptureBackend:raise SafeError('capability-unaccepted')
    guard=_projection_guard(backend,context,'projection-independent-readback',derived=True)
    raw=safe_path(raw,_deadline=guard.deadline);projection=safe_path(projection,_deadline=guard.deadline);b=guard.remaining_budgets()
    if b is None:raise SafeError('capability-unaccepted')
    before=describe(raw,budgets=guard.remaining_budgets(),**({'deadline':guard.deadline} if guard.supervisor_budgets is not None else {}))['readback'];after=describe(projection,budgets=guard.remaining_budgets(),**({'deadline':guard.deadline} if guard.supervisor_budgets is not None else {}))['readback'];guard.remaining_budgets();a={r['name']:r for r in iter_deadline(before['tables'],guard.deadline)};z={r['name']:r for r in iter_deadline(after['tables'],guard.deadline)}
    if before['schema_digest']!=after['schema_digest'] or a['quarantined_databases']!=z['quarantined_databases'] or z['agent_integrity_verifications']['rows']!=0:raise SafeError('verification-failed')
    if physical_identity(projection)!=context['physical_database_identity_digest']:raise SafeError('binding-mismatch')
    descriptor={'path':projection.name,**_metadata(projection,b['max_artifact_bytes'],deadline=guard.deadline)}
    result={'schema':'trasporto-quarantine-projection-content-verification-v1','binding':context['binding'],'raw_artifact':context['raw_artifact'],'projection_artifact':descriptor,**{k:context[k] for k in ('transform_id','transform_code_sha256','transform_policy_digest','target_identity_digest','formal_roots_digest','physical_database_identity_digest','observed')},'decision_schema_digest':before['schema_digest'],'decision_rows_before_digest':a['quarantined_databases']['typed_rows_digest'],'decision_rows_after_digest':z['quarantined_databases']['typed_rows_digest'],'cache_rows_after':0,'checks':after['checks']};native_validate('ProjectionVerify',result,_deadline=guard.deadline,_capture=True);return result

def project_quarantine(raw, destination, *, context, backend):
    """Fresh target-only projection. Request physical identity pins RAW input;
    the emitted inherited verification/manifest bind the actual projection inode.
    """
    from .quarantine import QuarantineCaptureBackend,project_cache
    from .integrity import exclusive_json
    validate('ProjectionContext',context)
    if type(backend) is not QuarantineCaptureBackend:raise SafeError('capability-unaccepted')
    guard=_projection_guard(backend,context,'before-projection');b=guard.remaining_budgets()
    raw=safe_path(raw);destination=safe_path(destination)
    if physical_identity(raw)!=context['physical_database_identity_digest'] or _metadata(raw,b['max_artifact_bytes'],deadline=guard.deadline)!={k:context['raw_restore'][k] for k in ('bytes','sha256')} or context['transform_code_sha256']!=_metadata(Path(__file__).parent/'quarantine.py',8*1024*1024,deadline=guard.deadline)['sha256']:raise SafeError('binding-mismatch')
    def guarded_namespace(parent,identity,phase):
        guard.check(context,phase);return backend.guard(parent,identity,phase)
    result=project_cache(raw,destination,budgets=guard.remaining_budgets(),namespace_guard=guarded_namespace);actual=dict(context,physical_database_identity_digest=result['physical_database_identity_digest'])
    try:verified=verify_projection_readback(raw,destination,context=actual,backend=backend)
    except BaseException:
        # Only the independently identified newly created projection is owned.
        # A replacement remains untouched; raw input is never a cleanup target.
        if time.monotonic()>=guard.deadline:raise SafeError('cleanup-unknown')
        if physical_identity(destination)==result['physical_database_identity_digest']:destination.unlink();_directory_sync(destination.parent)
        raise
    file=getattr(backend,'projection_receipt_root',destination.parent)/(destination.name+'.verification.json');exclusive_json(file,verified)
    a={r['name']:r for r in result['before']['tables']};z={r['name']:r for r in result['after']['tables']}
    receipt={'schema':'trasporto-quarantine-projection-v1','binding':context['binding'],'raw_generation_sha256':context['raw_generation_sha256'],'raw_artifact':context['raw_artifact'],'projection_artifact':verified['projection_artifact'],**{k:actual[k] for k in ('transform_id','transform_code_sha256','transform_policy_digest','target_identity_digest','formal_roots_digest','physical_database_identity_digest')},'decision_schema_digest':result['before']['schema_digest'],'decision_rows_before_digest':a['quarantined_databases']['typed_rows_digest'],'decision_rows_after_digest':z['quarantined_databases']['typed_rows_digest'],'cache_rows_before':a['agent_integrity_verifications']['rows'],'cache_rows_after':0,'cache_before_digest':a['agent_integrity_verifications']['typed_rows_digest'],'cache_after_digest':z['agent_integrity_verifications']['typed_rows_digest'],'independent_verification':{'path':file.name,**_metadata(file,b['max_command_bytes'],deadline=guard.deadline)},'unresolved_decisions_digest':a['quarantined_databases']['typed_rows_digest'],'unresolved_decision_count':a['quarantined_databases']['rows'],'state':'runtime_projection','operational_ready':False,'activation_allowed':False,'writers_started':[]};cvalidate('Projection',receipt);return receipt


def _rebind_published_projections(run,output):
    """Publication changes path identity; mint NEW independent staging proof.

    Never reuse the earlier scratch-path proof for the published staging file.
    This remains nonlive and grants no readiness or formal-root authority.
    """
    from .integrity import exclusive_json
    files=[]
    for record in run.projections:
        entry=record['entry'];target=output/run.mapping[entry['restore']['root_id']]/entry['restore']['path'];raw=output/record['raw_relative'];context=dict(record['context'],physical_database_identity_digest=physical_identity(target),observed={'start':run.execution.capture.clock(),'end':run.execution.capture.clock()});record['provider'].projection_context.budgets=run.remaining_budgets()
        # run.tick checks scratch ownership; runtime has moved and is explicitly
        # removed from that ledger before this independently checked readback.
        verified=verify_projection_readback(raw,target,context=context,backend=record['provider']);audit=output/'_audit';vf=audit/(entry['database_id']+'-published-verification.json');exclusive_json(vf,verified);_directory_sync(audit)
        receipt=dict(record['projection'],physical_database_identity_digest=context['physical_database_identity_digest'],independent_verification={'path':vf.relative_to(output).as_posix(),**_metadata(vf,run.budgets['max_command_bytes'],deadline=run.deadline)})
        cvalidate('Projection',receipt);rf=audit/(entry['database_id']+'-published-projection.json');exclusive_json(rf,receipt);_directory_sync(audit);files.append({'path':rf.relative_to(output).as_posix(),**_metadata(rf,run.budgets['max_command_bytes'],deadline=run.deadline)})
    return files


def _sync_runtime(run):
    count=total=0;directories=[]
    for directory,dirs,files in os.walk(run.runtime,followlinks=False):
        root=Path(directory);directories.append(root)
        if len(root.relative_to(run.runtime).parts)>run.budgets['max_depth']:raise SafeError('budget-exceeded')
        for name in dirs+files:
            run.tick();count+=1;path=root/name;info=path.lstat()
            if count>run.budgets['max_entries']:raise SafeError('budget-exceeded')
            if stat.S_ISLNK(info.st_mode):continue
            if stat.S_ISREG(info.st_mode):
                total+=info.st_size
                if total>run.policy['budgets']['max_output_bytes'] or info.st_nlink!=1:raise SafeError('budget-exceeded')
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
                try:os.fsync(fd)
                finally:os.close(fd)
            elif not stat.S_ISDIR(info.st_mode):raise SafeError('path-unsafe')
    for directory in reversed(directories):run.tick();_directory_sync(directory)
    return {'entries':count,'bytes':total}


def _write_staging_audit(run,final_native,gitreceipt,plan_digest):
    run.tree.mkdir('runtime/_audit');native=[];git=[]
    def write(name,value):
        file=run.tree.write('runtime/_audit/'+name,canonical(value)+b'\n');return {'path':file.relative_to(run.runtime).as_posix(),**_metadata(file,run.budgets['max_command_bytes'],deadline=run.deadline)}
    for record in run.receipts:
        dbid=record['database_id'];value={'schema':'trasporto-native-restore-readback-v1','binding':run.plan['binding'],'restore_plan_digest':plan_digest,'database_id':dbid,'raw_readback':record['readback'],'materialized_readback':final_native[dbid],'verified_before_final_modes':True,'operational_ready':False,'formal_runtime_materialized':False,'activation_allowed':False,'writers_started':[]};validate('NativeRestoreAudit',value);native.append(write('native-'+dbid+'.json',value))
    if gitreceipt is not None:git.append(write('git-readback.json',gitreceipt))
    for provider,proof in run.target_tool_proofs.items():
        original=run.output_root/proof['version_output']['path'];file=run.tree.write('runtime/_audit/'+provider+'-version.txt',original.read_bytes());proof['version_output']={'path':file.relative_to(run.runtime).as_posix(),**_metadata(file,run.budgets['max_command_bytes'],deadline=run.deadline)}
    return native,git


def apply_directory_modes(pins,*,deadline):
    """Finish safe directory modes through FDs pinned before publication/chmod.

    Descendant access is never temporarily widened; final0000 is supported.
    Logical/Git/native readback has finished before this final mode boundary.
    """
    for entry,fd,initial in pins:
        if time.monotonic()>=deadline:raise SafeError('budget-exceeded')
        mode=entry['mode']
        if type(mode) is not int or not 0<=mode<=0o777:raise SafeError('path-unsafe')
        current=os.fstat(fd)
        if not stat.S_ISDIR(current.st_mode) or (initial.st_dev,initial.st_ino)!=(current.st_dev,current.st_ino):raise SafeError('verification-failed')
        os.fchmod(fd,mode);os.fsync(fd);after=os.fstat(fd)
        if (initial.st_dev,initial.st_ino)!=(after.st_dev,after.st_ino) or stat.S_IMODE(after.st_mode)!=mode:raise SafeError('verification-failed')
    return True
