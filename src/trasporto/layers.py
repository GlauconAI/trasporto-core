"""Strict layered transfer records; independent trust is supplied by Controllers."""
import copy,hashlib,os,stat,unicodedata
from pathlib import Path
from .integrity import SafeError,canonical,digest,_deadline_check,iter_deadline,relative,safe_path,contains,read_json
from . import capture
from .transport import _metadata
SCHEMAS=Path(__file__).parent/'schemas'
_RESTORE=read_json(SCHEMAS/'restore-common.schema.json')['$defs']
_SHAPES={}
def _resolve(s,depth=0,domain='restore',deadline=None):
    _deadline_check(deadline)
    if depth>48:raise SafeError('invalid-schema')
    if isinstance(s,list):return [_resolve(v,depth+1,domain,deadline) for v in iter_deadline(s,deadline)]
    if not isinstance(s,dict):return s
    if '$ref' in s:
        ref=s['$ref'];target='capture' if ref.startswith('capture-common.schema.json#') else domain;return _resolve((capture._DEFS if target=='capture' else _RESTORE)[ref.split('/')[-1]],depth+1,target,deadline)
    return {('anyOf' if k=='oneOf' else k):_resolve(v,depth+1,domain,deadline) for k,v in iter_deadline(s.items(),deadline)}
def validate(name,value,*,_deadline=None,_capture=False):
    _deadline_check(_deadline)
    if _capture:
        if _deadline is None:return capture.validate(name,value)
        from .relocation import _node
        if name not in capture._DEFS or len(canonical(value,_deadline=_deadline))>capture.MAX_DOCUMENT:raise SafeError('invalid-schema')
        _node(_resolve(capture._DEFS[name],domain='capture',deadline=_deadline),value,deadline=_deadline);_deadline_check(_deadline);return value
    if _deadline is not None:
        from .relocation import _node
        if name not in _RESTORE or len(canonical(value,_deadline=_deadline))>capture.MAX_DOCUMENT:raise SafeError('invalid-schema')
        if name not in _SHAPES:_SHAPES[name]=_resolve(_RESTORE[name],deadline=_deadline)
        _node(_SHAPES[name],value,deadline=_deadline);_deadline_check(_deadline);return value
    if name not in _RESTORE or len(canonical(value))>capture.MAX_DOCUMENT:raise SafeError('invalid-schema')
    if name not in _SHAPES:_SHAPES[name]=_resolve(_RESTORE[name])
    capture._shape(_SHAPES[name],value);return value
def _key(e):return e['root_id'],e['path']
def _alias(e):return e['root_id'],unicodedata.normalize('NFC',e['path']).casefold()
def _unique(items,key):
    result={}
    for item in items:
        k=key(item)
        if k in result:raise SafeError('coverage-conflict')
        result[k]=item
    return result

def verify_layer_manifest(manifest, *, trusted_digest, binding):
    capture.validate('Binding',binding)
    if type(manifest) is not dict:raise SafeError('invalid-schema')
    if digest(manifest)!=trusted_digest:raise SafeError('binding-mismatch')
    if manifest.get('schema')=='trasporto-layer-manifest-v1':
        capture.validate('Layer',manifest)
        if manifest['entry_manifest_digest']!=digest(manifest['entries']):raise SafeError('binding-mismatch')
        _unique(manifest['entries'],lambda e:_alias(e['key']));_unique(manifest['payloads'],lambda f:unicodedata.normalize('NFC',f['path']).casefold())
    elif manifest.get('schema')=='trasporto-transfer-set-v1':validate('TransportSet',manifest);_validate_transfer(manifest)
    else:raise SafeError('invalid-schema')
    if manifest['binding']!=binding:raise SafeError('binding-mismatch')
    return copy.deepcopy(manifest)

def _validate_transfer(t):
    payloads=_unique(t['payloads'],lambda p:p['payload_id']);paths=set();aliases=set();shards=set();ciphers=set()
    if not payloads:raise SafeError('coverage-conflict')
    for p in payloads.values():
        f=p['file'];relative(f['path']);alias=unicodedata.normalize('NFC',f['path']).casefold()
        if f['path'] in paths or alias in aliases or not p['shards']:raise SafeError('coverage-conflict')
        paths.add(f['path']);aliases.add(alias);offset=0
        for i,s in enumerate(p['shards']):
            relative(s['ciphertext']['path']);r=s['receipt']
            if (s['shard_id'] in shards or unicodedata.normalize('NFC',s['ciphertext']['path']).casefold() in ciphers or s['index']!=i or s['offset']!=offset or digest(r)!=s['receipt_digest'] or r['plaintext']!=s['plaintext'] or r['ciphertext']!={k:s['ciphertext'][k] for k in ('bytes','sha256')} or (r['operation'],r['generation'],r['plan_digest'])!=(t['binding']['operation_id'],t['binding']['generation_id'],t['capture_plan_digest'])):raise SafeError('binding-mismatch')
            if s['plaintext']['bytes']==0 and (f['bytes']!=0 or len(p['shards'])!=1):raise SafeError('coverage-conflict')
            shards.add(s['shard_id']);ciphers.add(unicodedata.normalize('NFC',s['ciphertext']['path']).casefold());offset+=s['plaintext']['bytes']
        if offset!=f['bytes']:raise SafeError('coverage-conflict')
    for f in [t['capture_set'],*([t['source_supplement']] if 'source_supplement' in t else []),*t['supplement_layers']]:
        if f['path'] not in paths or next(p['file'] for p in payloads.values() if p['file']['path']==f['path'])!=f:raise SafeError('coverage-conflict')

def _document_join(d,kind,payloadmap,binding):
    (validate if kind=='SourceSupplement' else capture.validate)(kind,d['document']);f=d['file'];relative(f['path']);p=payloadmap.get(f['path'])
    if p is None or p['file']!=f or d['document'].get('binding',binding)!=binding:raise SafeError('binding-mismatch')
    return d['document']

def validate_inventory_extension(profile,inventory,*,base_profile,base_inventory):
    """Backward-bound additive typed-link roots, never an S04 reinterpretation.

    Existing resources/DB authority remain fixed. Extra old-root entries are only
    known official audit sidecars explicitly discarded, not runtime payloads.
    """
    from .capture import validate_capture_profile,_inventory_contract
    validate_capture_profile(profile);validate_capture_profile(base_profile);capture.validate('Inventory',inventory);capture.validate('Inventory',base_inventory);_inventory_contract(profile,inventory);_inventory_contract(base_profile,base_inventory)
    if inventory['binding']!=base_inventory['binding'] or inventory['databases']!=base_inventory['databases']:raise SafeError('binding-mismatch')
    if (profile['source']['identity_id'],profile['source']['openclaw_version'],profile['target']['identity_id'],profile['target']['openclaw_version'],profile['staging_root'])!=(base_profile['source']['identity_id'],base_profile['source']['openclaw_version'],base_profile['target']['identity_id'],base_profile['target']['openclaw_version'],base_profile['staging_root']):raise SafeError('binding-mismatch')
    roots={r['id']:r for r in profile['source']['roots']};oldroots={r['id']:r for r in base_profile['source']['roots']}
    if any(roots.get(k)!=v for k,v in oldroots.items()):raise SafeError('binding-mismatch')
    oldrules={r['id']:r for r in base_profile['resources']};rules={r['id']:r for r in profile['resources']}
    if any(rules.get(k)!=v for k,v in oldrules.items()):raise SafeError('coverage-conflict')
    sidecars={_key(d['key'])[:-1]+(d['key']['path']+suffix,) for d in base_inventory['databases'] if d['provider_id']=='official-openclaw-v1' for suffix in ('-wal','-shm','-journal')}
    for rule in profile['resources']:
        if rule['id'] in oldrules:continue
        if rule['key']['root_id'] in oldroots:
            if _key(rule['key']) not in sidecars or rule['disposition']!='discard' or rule['required']:raise SafeError('coverage-conflict')
        elif rule['disposition']!='external' or rule['database_type'] is not None or rule['provider_id'] is not None:raise SafeError('coverage-conflict')
    old={_key(e['key']):e for e in base_inventory['entries']};full={_key(e['key']):e for e in inventory['entries']}
    for key,e in old.items():
        current=full.get(key)
        if current is None:raise SafeError('coverage-conflict')
        if key in sidecars:continue
        a,b=copy.deepcopy(e),copy.deepcopy(current)
        if a['kind']=='directory':a.pop('nlink');b.pop('nlink')
        if a!=b:raise SafeError('source-drift')
    for key,e in full.items():
        if key in old:continue
        if key[0] in oldroots:
            if key not in sidecars or e['disposition']!='discard' or e['required']:raise SafeError('coverage-conflict')
        elif e['kind'] not in ('directory','symlink') or e['database_id'] is not None or e['disposition']!='external':raise SafeError('coverage-conflict')
    return True

def _payload_purposes(cs,generation,layers,specs,files):
    purposes={name:'capture-document' for name in files}
    purposes[cs['official_archive']['artifact']['path']]='audit-only'
    for e in generation['entries']:
        purposes[e['artifact']['path']]='native-artifact'
        if e['provider_manifest'] is not None:purposes[e['provider_manifest']['path']]='provider-manifest'
    for l in layers:
        if l['kind'] not in ('non-db-semantic','non-db-delta'):continue
        expected={e['payload_path'] for e in l['entries'] if e['payload_path'] is not None}
        if {f['path'] for f in l['payloads']}!=expected:raise SafeError('coverage-conflict')
        for name in expected:purposes[name]='semantic-file' if l['kind']=='non-db-semantic' else 'delta-file'
    for spec in specs:
        purposes[spec['bundle']['path']]='git-bundle';specfiles=[f for f in files.values() if f['sha256']==hashlib.sha256(canonical(spec)+b'\n').hexdigest()]
        if len(specfiles)!=1:raise SafeError('binding-mismatch')
        purposes[specfiles[0]['path']]='git-records';required={spec['bundle']['path'],specfiles[0]['path']}
        for wt in spec['worktrees']:
            for key,purpose in [('index_records','capture-document'),('status_records','capture-document'),('index_patch','git-index-patch'),('worktree_patch','git-worktree-patch'),('untracked_layer','git-untracked')]:
                purposes[wt[key]['path']]=purpose;required.add(wt[key]['path'])
            for e in wt['final_entries']:
                if e['payload_path'] is not None:purposes[e['payload_path']]='git-untracked';required.add(e['payload_path'])
        matches=[l for l in layers if l['kind']=='git-base' and any(f['path']==spec['bundle']['path'] for f in l['payloads'])]
        if len(matches)!=1 or {f['path'] for f in matches[0]['payloads']}!=required:raise SafeError('coverage-conflict')
    return purposes

def verify_transfer_inputs(inputs, *, policy):
    """Pure whole-set joins; physical/exact-file validation is separate ingress."""
    validate('RestoreInput',inputs);validate('Policy',policy)
    t=verify_layer_manifest(inputs['transfer'],trusted_digest=policy['trusted_transfer_digest'],binding=policy['binding'])
    if t['capture_set']['sha256']!=policy['trusted_capture_set_sha256']:raise SafeError('binding-mismatch')
    expected=_unique(policy['trusted_receipts'],lambda r:r['shard_id']);actual={s['shard_id']:s['receipt_digest'] for p in t['payloads'] for s in p['shards']}
    if actual!={k:v['digest'] for k,v in expected.items()}:raise SafeError('binding-mismatch')
    if sum(p['file']['bytes'] for p in t['payloads'])>policy['budgets']['max_plaintext_bytes']:raise SafeError('budget-exceeded')
    payloads={p['file']['path']:p for p in t['payloads']};b=policy['binding'];cs=_document_join(inputs['capture_set'],'Set',payloads,b)
    supplement=_document_join(inputs['source_supplement'],'SourceSupplement',payloads,b)
    if inputs['source_supplement']['file']!=t['source_supplement'] or supplement['capture_set']!=t['capture_set'] or digest(supplement['base_inventory'])!=cs['inventory_digest']:raise SafeError('binding-mismatch')
    if inputs['capture_set']['file']!=t['capture_set'] or cs['capture_plan_digest']!=t['capture_plan_digest']:raise SafeError('binding-mismatch')
    generation=_document_join(inputs['native_generation'],'Generation',payloads,b)
    if inputs['native_generation']['file']!=cs['native_generation'] or generation['capture_plan_digest']!=cs['capture_plan_digest'] or generation['inventory_digest']!=cs['inventory_digest']:raise SafeError('binding-mismatch')
    supplied=_unique(inputs['layers'],lambda d:d['file']['path']);expectedlayers={r['filename']:{'path':r['filename'],'bytes':r['bytes'],'sha256':r['sha256']} for r in cs['layers']}
    for f in t['supplement_layers']:
        if f['path'] in expectedlayers:raise SafeError('coverage-conflict')
        expectedlayers[f['path']]=f
    if {k:d['file'] for k,d in supplied.items()}!=expectedlayers:raise SafeError('coverage-conflict')
    layers=[]
    for d in supplied.values():
        layer=_document_join(d,'Layer',payloads,b);verify_layer_manifest(layer,trusted_digest=digest(layer),binding=b)
        if layer['native_generation_sha256']!=cs['native_generation']['sha256']:raise SafeError('binding-mismatch')
        if layer['kind']=='non-db-semantic' and layer['official_archive_sha256']!=cs['official_archive']['artifact']['sha256']:raise SafeError('binding-mismatch')
        for f in layer['payloads']:
            if payloads.get(f['path'],{}).get('file')!=f:raise SafeError('coverage-conflict')
        for e in layer['entries']:
            if e['payload_path'] is not None:
                p=payloads.get(e['payload_path'])
                if p is None or (e['bytes'],e['sha256'])!=(p['file']['bytes'],p['file']['sha256']):raise SafeError('binding-mismatch')
        layers.append(layer)
    layers.sort(key=lambda l:l['sequence']);_unique(layers,lambda l:l['sequence']);_unique(layers,lambda l:l['layer_id'])
    coverage=_document_join(inputs['coverage'],'Coverage',payloads,b)
    if inputs['coverage']['file']!=cs['coverage_report']:raise SafeError('binding-mismatch')
    verifies=_unique(inputs['native_verifications'],lambda d:d['document']['database_id']);entries=_unique(generation['entries'],lambda d:d['database_id']);_unique(generation['entries'],lambda d:_key(d['restore']))
    if set(verifies)!=set(entries):raise SafeError('coverage-conflict')
    for dbid,e in entries.items():
        v=_document_join(verifies[dbid],'Verify',payloads,b)
        if verifies[dbid]['file']!=e['verification'] or v['capture_plan_digest']!=cs['capture_plan_digest']:raise SafeError('binding-mismatch')
        for k in ('database_id','database_type','provider_id','artifact','provider_manifest','source_identity_receipt_digest','transformation'):
            if v[k]!=e[k]:raise SafeError('binding-mismatch')
        if payloads.get(e['artifact']['path'],{}).get('file')!=e['artifact']:raise SafeError('coverage-conflict')
        if e['provider_manifest'] is not None and payloads.get(e['provider_manifest']['path'],{}).get('file')!=e['provider_manifest']:raise SafeError('coverage-conflict')
    for spec in inputs['git_specs']:
        validate('GitSpec',spec)
        if spec['binding']!=b or spec['configuration_policy_digest']!=policy['git_configuration_policy_digest']:raise SafeError('binding-mismatch')
        matches=[p for p in t['payloads'] if p['purpose']=='git-records' and p['file']['sha256']==hashlib.sha256(canonical(spec)+b'\n').hexdigest()]
        if len(matches)!=1:raise SafeError('binding-mismatch')
    _unique(inputs['git_specs'],lambda s:s['repository_id'])
    required={inputs['source_supplement']['file']['path'],'capture-plan.json',inputs['capture_set']['file']['path'],inputs['native_generation']['file']['path'],inputs['coverage']['file']['path']}
    required.update(f['path'] for f in cs['freeze_receipts'])
    required.update(f['path'] for k,f in cs['official_archive'].items() if k!='interval')
    for d in inputs['layers']+inputs['native_verifications']:required.add(d['file']['path'])
    for e in generation['entries']:
        required.update(f['path'] for f in [e['artifact'],e['provider_manifest'],e['verification']] if f is not None)
    for layer in layers:required.update(f['path'] for f in layer['payloads'])
    for spec in inputs['git_specs']:
        if spec['source_inventory_digest']!=supplement['inventory_digest']:raise SafeError('binding-mismatch')
        if not capture._time(cs['capture_interval']['end'])<=capture._time(spec['source_capture_interval']['start'])<=capture._time(spec['source_capture_interval']['end'])<=capture._time(t['interval']['start']):raise SafeError('binding-mismatch')
        required.add(spec['bundle']['path'])
        for wt in spec['worktrees']:
            required.update(wt[k]['path'] for k in ('index_records','status_records','index_patch','worktree_patch','untracked_layer'))
            required.update(e['payload_path'] for e in wt['final_entries'] if e['payload_path'] is not None)
    if set(payloads)!=required:raise SafeError('coverage-conflict')
    purposes=_payload_purposes(cs,generation,layers,inputs['git_specs'],{k:p['file'] for k,p in payloads.items()})
    if any(p['purpose']!=purposes[name] for name,p in payloads.items()):raise SafeError('coverage-conflict')
    return {'payloads':copy.deepcopy(t['payloads']),'ordered_layers':copy.deepcopy(layers),'databases':copy.deepcopy(generation['entries']),'coverage':copy.deepcopy(coverage)}

def verify_physical_transfer(inputs, *, policy, deadline=None):
    import time
    deadline=deadline if deadline is not None else time.monotonic()+policy['budgets']['total_seconds'];joined=verify_transfer_inputs(inputs,policy=policy);root=safe_path(policy['input_root']);f=root/'transfer-set.json';initial=root.lstat()
    if not stat.S_ISDIR(initial.st_mode) or initial.st_uid!=os.getuid() or stat.S_IMODE(initial.st_mode)!=0o700:raise SafeError('path-unsafe')
    if _metadata(f,capture.MAX_DOCUMENT,deadline=deadline)['sha256']!=policy['trusted_transfer_file_sha256'] or read_json(f)!=inputs['transfer']:raise SafeError('binding-mismatch')
    expected={'transfer-set.json'}
    for p in joined['payloads']:
        for s in p['shards']:
            f=s['ciphertext'];path=safe_path(root/f['path']);expected.add(f['path'])
            if not contains(root,path,strict=True) or _metadata(path,policy['budgets']['max_payload_bytes'],deadline=deadline)!={k:f[k] for k in ('bytes','sha256')}:raise SafeError('verification-failed')
    observed=set();observed_dirs=set();count=0;expected_dirs={str(p) for name in expected for p in Path(name).parents if str(p)!='.'}
    for directory,dirs,files in os.walk(root,followlinks=False):
        if len(Path(directory).relative_to(root).parts)>policy['budgets']['max_depth'] or time.monotonic()>=deadline:raise SafeError('budget-exceeded')
        for name in dirs+files:
            count+=1
            if count>policy['budgets']['max_entries']:raise SafeError('budget-exceeded')
            path=Path(directory)/name;info=path.lstat()
            if stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)) or info.st_dev!=root.stat().st_dev:raise SafeError('path-unsafe')
            if stat.S_ISREG(info.st_mode):observed.add(path.relative_to(root).as_posix())
            else:observed_dirs.add(path.relative_to(root).as_posix())
    if observed!=expected or observed_dirs!=expected_dirs:raise SafeError('coverage-conflict')
    final=root.lstat()
    if (initial.st_dev,initial.st_ino)!=(final.st_dev,final.st_ino):raise SafeError('source-drift')
    return joined

def check_packet(binding,*,deadline=None):
    capture.validate('Binding',binding)
    if _metadata(safe_path(binding['packet']['canonical_path']),capture.MAX_DOCUMENT,deadline=deadline)['sha256']!=binding['packet']['sha256']:raise SafeError('binding-mismatch')
    return True

class AgeBackend:
    """Operator-pinned age tool, key context and authenticated currentness."""
    def __init__(self,executable,*,tool_sha256,environment,execution_context,identity=None,recipient_digest=None):
        from .capture import CaptureExecutionContext
        from .transport import _executable,_sha
        self.executable=_executable(executable);self.tool_sha256=_sha(tool_sha256)
        if type(execution_context) is not CaptureExecutionContext or type(environment) is not dict:raise SafeError('capability-unaccepted')
        allowed={'HOME','TMPDIR','XDG_CONFIG_HOME','XDG_STATE_HOME','XDG_CACHE_HOME','PATH','LANG','TZ'}
        if set(environment)-allowed or any(type(v) is not str for v in environment.values()):raise SafeError('capability-unaccepted')
        self.environment=dict(environment);self.execution=execution_context;self.identity=safe_path(identity) if identity is not None else None;self.recipient_digest=recipient_digest;self.check_identity()
    def check_identity(self):
        if _metadata(self.executable,128*1024*1024)['sha256']!=self.tool_sha256:raise SafeError('capability-unaccepted')
    def current(self,binding,phase,policy):
        import time
        deadline=getattr(self,'deadline',None)
        if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
        self.check_identity()
        if binding!=self.execution.binding:raise SafeError('binding-mismatch')
        if not all(callable(f) for f in (self.execution.current_reader,self.execution.freeze_observer,self.execution.clock)):raise SafeError('capability-unaccepted')
        check_packet(binding,deadline=deadline);result=self.execution.check_current(binding,phase,policy)
        if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
        return result

def _source_inventory(profile,*,binding,policy,deadline):
    """Reuse immutable S04 inventory with only its remaining time allocation.

    Inventory results bind binding/observed bytes, not the input policy digest.
    Do not modify the raw capture policy used by CaptureSet verification.
    """
    import time
    from .inventory import inventory
    remaining=int(deadline-time.monotonic())
    if remaining<1:raise SafeError('budget-exceeded')
    allocated=copy.deepcopy(policy);allocated['budgets']['deadline_seconds']=min(remaining,policy['budgets']['deadline_seconds'])
    result=inventory(profile,binding=binding,policy=allocated)
    if time.monotonic()>=deadline:raise SafeError('budget-exceeded')
    return result

def _verify_source_capture_worker(request):
    """One fixed pure verifier entrypoint; request data never selects code."""
    from .integrity import fields
    value=read_json(request,max_bytes=2*capture.MAX_DOCUMENT);fields(value,('capture','policy'))
    item=value['capture'];fields(item,('root','manifest','trusted_sha256'))
    try:
        capture.verify_capture_set(item['manifest'],trusted_digest=item['trusted_sha256'],files=item['root'],binding=value['policy']['binding'],policy=value['policy']['capture_policy'])
        result={'ok':True}
    except SafeError as exc:result={'ok':False,'error':str(exc)}
    print(canonical(result).decode('utf-8'))

def _capture_source(value,policy,*,deadline=None,supervisor_budgets=None):
    from .integrity import fields,overlaps
    fields(value,('root','manifest','trusted_sha256'));root=safe_path(value['root']);capture.validate('Set',value['manifest'])
    if supervisor_budgets is not None:
        capture.validate('Budget',supervisor_budgets)
        if deadline is None:raise SafeError('budget-exceeded')
    if deadline is None:
        capture.verify_capture_set(value['manifest'],trusted_digest=value['trusted_sha256'],files=root,binding=policy['binding'],policy=policy['capture_policy'])
        return root,value['manifest']
    # Preserve the accepted S04 verifier bytes/signature. Its complete hash scan
    # runs in the existing fixed bounded executor with the OUTER remaining
    # deadline; its internal budget cannot reset the source operation's budget.
    import time,tempfile,sys
    from .capture_backends import run_bounded
    from .quarantine import _worker_environment
    from .transport import OwnedTree
    remaining=int(deadline-time.monotonic())
    if remaining<1:raise SafeError('budget-exceeded')
    b=copy.deepcopy(policy['capture_policy']['budgets']);b['deadline_seconds']=min(remaining,b['deadline_seconds'])
    # Constructor-only supervision allocation, never verifier/request policy.
    # A TARGET may tighten every cap consumed by run_bounded, but cannot widen
    # SOURCE limits or reset the caller's remaining absolute deadline.
    if supervisor_budgets is not None:
        for key in ('deadline_seconds','max_memory_bytes','max_scratch_bytes','max_entries','max_depth','max_artifact_bytes','max_command_bytes'):
            b[key]=min(b[key],supervisor_budgets[key])
    request={'capture':value,'policy':policy};data=canonical(request)+b'\n'
    if len(data)>min(2*capture.MAX_DOCUMENT,b['max_memory_bytes']//4,b['max_scratch_bytes']//2):raise SafeError('budget-exceeded')
    parent=safe_path(Path(tempfile.gettempdir()).resolve());protected=[root,safe_path(policy['output_root']),*[safe_path(p) for p in policy['capture_policy']['forbidden_roots']]]
    if any(contains(p,parent) for p in protected):raise SafeError('path-unsafe')
    tree=OwnedTree(parent,prefix='.trasporto-source-check-')
    try:
        if any(overlaps(tree.root,p) for p in protected):raise SafeError('path-unsafe')
        requestfile=tree.write('request.json',data);output=tree.root/'stdout'
        program="import sys;sys.path.insert(0,sys.argv[1]);from trasporto.layers import _verify_source_capture_worker;_verify_source_capture_worker(sys.argv[2])"
        argv=[str(Path(sys.executable).resolve()),'-I','-B','-c',program,str(Path(__file__).resolve().parent.parent),str(requestfile)]
        run_bounded(argv,output,environment=_worker_environment(tree.root),cwd=tree.root,budgets=b,scratch_root=tree.root,owned_ledger=tree)
        result=read_json(output,max_bytes=4096)
        if type(result) is not dict or type(result.get('ok')) is not bool:raise SafeError('backend-refused')
        if time.monotonic()>=deadline:raise SafeError('budget-exceeded')
        if not result['ok']:
            fields(result,('ok','error'))
            if type(result['error']) is not str or not 0<len(result['error'])<=512:raise SafeError('backend-refused')
            raise SafeError(result['error'])
        fields(result,('ok',))
        return root,value['manifest']
    finally:tree.cleanup(deadline=deadline)

def _capture_files(root,cs,*,deadline=None):
    """Exact mandatory closed capture DAG, not unrelated output scratch."""
    files={}
    def add(f):
        capture.validate('File',f)
        if f['path'] in files and files[f['path']]!=f:raise SafeError('binding-mismatch')
        if _metadata(root/f['path'],2**63-1,deadline=deadline)!={k:f[k] for k in ('bytes','sha256')}:raise SafeError('verification-failed')
        files[f['path']]=f
    add({'path':'capture-set.json',**_metadata(root/'capture-set.json',capture.MAX_DOCUMENT,deadline=deadline)})
    add({'path':'capture-plan.json',**_metadata(root/'capture-plan.json',capture.MAX_DOCUMENT,deadline=deadline)})
    for f in [cs['native_generation'],cs['coverage_report'],*cs['freeze_receipts']]:add(f)
    for k,f in cs['official_archive'].items():
        if k!='interval':add(f)
    gen=read_json(root/cs['native_generation']['path'])
    for e in gen['entries']:
        for f in [e['artifact'],e['provider_manifest'],e['verification']]:
            if f is not None:add(f)
    for ref in cs['layers']:
        f={'path':ref['filename'],'bytes':ref['bytes'],'sha256':ref['sha256']};add(f)
        for p in read_json(root/f['path'])['payloads']:add(p)
    return files

def seal_layers(capture, supplement, *, policy, backend):
    """SOURCE-only complete set sealing, independently encrypted plaintext shards.

    The returned receipt vector is for selection by the trusted source Controller
    before transport. Copying it from untrusted target metadata is not trust.
    """
    import time
    from .integrity import fields,exclusive_json,overlaps
    from .transport import seal_file,OwnedTree
    from .quarantine import _directory_sync
    from .archive import _publish
    begun=time.monotonic();validate('SealPolicy',policy)
    if type(backend) is not AgeBackend:raise SafeError('capability-unaccepted')
    binding=policy['binding'];b=policy['capture_policy']['budgets'];deadline=begun+b['deadline_seconds'];backend.deadline=deadline
    backend.current(binding,'before-seal-inputs',policy['capture_policy'])
    fields(supplement,('root','document'));validate('SourceSupplement',supplement['document'])
    root,cs=_capture_source(capture,policy,deadline=deadline);sr=safe_path(supplement['root']);sup=supplement['document']
    if sup['binding']!=binding or sup['capture_set']!={'path':'capture-set.json',**_metadata(root/'capture-set.json',__import__('trasporto.capture',fromlist=['MAX_DOCUMENT']).MAX_DOCUMENT,deadline=deadline)} or digest(sup['base_inventory'])!=cs['inventory_digest']:raise SafeError('binding-mismatch')
    supplement_file={'path':'supplement/source-supplement.json',**_metadata(sr/'supplement/source-supplement.json',8*1024*1024,deadline=deadline)}
    if read_json(sr/supplement_file['path'])!=sup:raise SafeError('binding-mismatch')
    if digest(sup['profile'])!=sup['profile_digest'] or digest(sup['inventory'])!=sup['inventory_digest']:raise SafeError('binding-mismatch')
    validate_inventory_extension(sup['profile'],sup['inventory'],base_profile=sup['base_profile'],base_inventory=sup['base_inventory'])
    from .git_restore import _source_inventory_stable
    _source_inventory_stable(sup['inventory'],_source_inventory(sup['profile'],binding=binding,policy=policy['capture_policy'],deadline=deadline))
    output=safe_path(policy['output_root'])
    if policy['chunk_bytes']>b['max_memory_bytes']//8:raise SafeError('budget-exceeded')
    if output.exists() or any(overlaps(output,p) for p in [root,sr,*[r['source_path'] for r in sup['profile']['source']['roots']],*policy['capture_policy']['forbidden_roots']]):raise SafeError('path-unsafe')
    backend.current(binding,'before-seal',policy['capture_policy']);files=_capture_files(root,cs,deadline=deadline);sources={name:root/name for name in files}
    files[supplement_file['path']]=supplement_file;sources[supplement_file['path']]=sr/supplement_file['path']
    for f in sup['files']:
        if f['path'] in files:raise SafeError('coverage-conflict')
        path=safe_path(sr/f['path'])
        if not contains(sr,path,strict=True) or _metadata(path,b['max_artifact_bytes'],deadline=deadline)!={k:f[k] for k in ('bytes','sha256')}:raise SafeError('verification-failed')
        files[f['path']]=f;sources[f['path']]=path
    if len(files)>b['max_entries'] or sum(f['bytes'] for f in files.values())>b['max_scratch_bytes']:raise SafeError('budget-exceeded')
    source_layers=[read_json(root/r['filename']) for r in cs['layers']]+[read_json(sr/f['path']) for f in sup['layers']]
    purposes=_payload_purposes(cs,read_json(root/cs['native_generation']['path']),source_layers,sup['git_specs'],files)
    backend.execution.namespace_guard(output.parent,None,'before-layer-seal')
    tree=OwnedTree(output.parent,prefix='.trasporto-seal-');published=False;start=backend.execution.clock();payloads=[];trust=[];shard_count=0;cipher_bytes=0
    try:
        for number,(name,f) in enumerate(sorted(files.items())):
            if time.monotonic()>=deadline:raise SafeError('budget-exceeded')
            path=sources[name];before=_metadata(path,b['max_artifact_bytes'],deadline=deadline);shards=[];offset=0
            with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
                index=0
                while offset<f['bytes'] or index==0:
                    data=stream.read(min(policy['chunk_bytes'],f['bytes']-offset));chunk=tree.write('chunk',data)
                    shardid='p'+str(number)+'s'+str(index);cipher=tree.root/(shardid+'.age')
                    backend.current(binding,'seal-shard',policy['capture_policy'])
                    receipt=seal_file(chunk,cipher,executable=backend.executable,recipient=policy['recipient'],operation=binding['operation_id'],generation=binding['generation_id'],plan_digest=cs['capture_plan_digest'],max_input_bytes=max(1,policy['chunk_bytes']),max_output_bytes=policy['max_ciphertext_bytes'],timeout=min(3600,max(.001,deadline-time.monotonic())),environment=backend.environment,resource_budget=b)
                    tree.register(cipher);tree.entries.pop(chunk);chunk.unlink();shard_count+=1;cipher_bytes+=receipt['ciphertext']['bytes']
                    if shard_count>b['max_entries'] or cipher_bytes>b['max_scratch_bytes']:raise SafeError('budget-exceeded')
                    rd=digest(receipt);shards.append({'shard_id':shardid,'index':index,'offset':offset,'plaintext':receipt['plaintext'],'ciphertext':{'path':cipher.name,**receipt['ciphertext']},'receipt':receipt,'receipt_digest':rd});trust.append({'shard_id':shardid,'digest':rd});offset+=len(data);index+=1
                    if index>b['max_entries'] or len(canonical(payloads))+len(canonical(shards))>min(8*1024*1024,b['max_memory_bytes']//8):raise SafeError('budget-exceeded')
            if _metadata(path,b['max_artifact_bytes'],deadline=deadline)!=before:raise SafeError('source-drift')
            # Purpose is a closed semantic tag, never a dispatch or executable.
            purpose=purposes[name]
            payloads.append({'payload_id':'p'+str(number),'purpose':purpose,'file':f,'shards':shards})
        t={'schema':'trasporto-transfer-set-v1','binding':binding,'capture_plan_digest':cs['capture_plan_digest'],'capture_set':sup['capture_set'],'source_supplement':supplement_file,'supplement_layers':sup['layers'],'payloads':payloads,'interval':{'start':start,'end':backend.execution.clock()},'algorithm':'age-1.3.2-X25519','state':'prepared-not-current','activation_allowed':False,'writers_started':[]}
        verify_layer_manifest(t,trusted_digest=digest(t),binding=binding);file=tree.write('transfer-set.json',canonical(t)+b'\n');metadata=_metadata(file,8*1024*1024,deadline=deadline)
        _source_inventory_stable(sup['inventory'],_source_inventory(sup['profile'],binding=binding,policy=policy['capture_policy'],deadline=deadline))
        backend.current(binding,'before-seal-publication',policy['capture_policy']);backend.execution.namespace_guard(output.parent,None,'before-layer-seal-publication');tree.assert_exact();_directory_sync(tree.root);_publish(tree.root,output);published=True;_directory_sync(output.parent)
        def doc(f):return {'file':f,'document':read_json(sources[f['path']])}
        ri={'schema':'trasporto-restore-input-v1','transfer':t,'capture_set':doc(t['capture_set']),'source_supplement':doc(t['source_supplement']),'native_generation':doc(cs['native_generation']),'layers':[doc(files[r['filename']]) for r in cs['layers']]+[doc(f) for f in sup['layers']],'coverage':doc(cs['coverage_report']),'native_verifications':[doc(e['verification']) for e in read_json(root/cs['native_generation']['path'])['entries']],'git_specs':sup['git_specs']}
        validate('RestoreInput',ri)
        return {'manifest':t,'manifest_file':str(output/'transfer-set.json'),'manifest_sha256':metadata['sha256'],'trusted_receipts':trust,'restore_input':ri}
    except BaseException:
        if published:raise SafeError('publication-unknown') from None
        if tree.root.exists():tree.cleanup(deadline=deadline)
        raise
