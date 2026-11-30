"""Strict Packet-bound offline capture. Prepared artifacts never confer authority."""
import copy
from datetime import datetime
from pathlib import Path
import re
from .integrity import SafeError,canonical,digest,fields,relative,safe_path,overlaps,contains,read_json

MAX_DOCUMENT=8*1024*1024
_DEFS=read_json(Path(__file__).parent/'schemas/capture-common.schema.json')['$defs']
PROVIDERS={'official-openclaw-v1','trasporto-quarantine-sqlite-v1'}
OFFICIAL_ACTIONS={'sqlite-create-global','sqlite-create-agent','sqlite-verify','sqlite-restore','archive-create','archive-verify','archive-audit-restore','derive-non-db'}
QUARANTINE_ACTIONS={'quarantine-capture','quarantine-verify','quarantine-restore'}

def _shape(s,v,depth=0):
    if depth>64:raise SafeError('invalid-schema')
    if '$ref' in s:return _shape(_DEFS[s['$ref'].split('/')[-1]],v,depth+1)
    if 'const' in s and (type(v) is not type(s['const']) or v!=s['const']):raise SafeError('invalid-schema')
    if 'enum' in s and not any(type(v) is type(x) and v==x for x in s['enum']):raise SafeError('invalid-schema')
    if 'anyOf' in s:
        for sub in s['anyOf']:
            try:_shape(sub,v,depth+1);break
            except SafeError:pass
        else:raise SafeError('invalid-schema')
    types={'object':dict,'array':list,'string':str,'integer':int,'boolean':bool,'null':type(None)}
    if 'type' in s and type(v) is not types[s['type']]:raise SafeError('invalid-schema')
    if isinstance(v,dict):
        if set(s.get('required',()))-set(v) or s.get('additionalProperties') is False and set(v)-set(s.get('properties',{})):raise SafeError('invalid-schema')
        for k,sub in s.get('properties',{}).items():
            if k in v:_shape(sub,v[k],depth+1)
    if isinstance(v,list):
        if not s.get('minItems',0)<=len(v)<=s.get('maxItems',100000):raise SafeError('invalid-schema')
        if 'items' in s:
            for item in v:_shape(s['items'],item,depth+1)
    if isinstance(v,str):
        if not s.get('minLength',0)<=len(v)<=s.get('maxLength',4096) or '\x00' in v:raise SafeError('invalid-schema')
        if 'pattern' in s and re.fullmatch(s['pattern'],v) is None:raise SafeError('invalid-schema')
        desc=s.get('description','')
        if 'safe-relative' in desc:relative(v)
        if 'absolute POSIX' in desc:
            # Shape-only lexical check; foreign facts never inspect local paths.
            if not v.startswith('/') or '//' in v or '\\' in v or any(x in ('.','..') for x in v.split('/')):raise SafeError('path-unsafe')
        if 'pattern' in s and s['pattern'].startswith('^\\d{4}'):
            try:datetime.fromisoformat(v)
            except ValueError:raise SafeError('invalid-schema') from None
    if type(v) is int and not s.get('minimum',-2**63)<=v<=s.get('maximum',2**63-1):raise SafeError('invalid-schema')
    for clause in s.get('allOf',[]):
        if 'if' in clause:
            try:_shape(clause['if'],v,depth+1);matched=True
            except SafeError:matched=False
            _shape(clause.get('then' if matched else 'else',{}),v,depth+1)
        else:_shape(clause,v,depth+1)

def validate(name,value):
    if len(canonical(value))>MAX_DOCUMENT or name not in _DEFS:raise SafeError('invalid-schema')
    _shape(_DEFS[name],value)
    return value

def _time(s):return datetime.fromisoformat(s)

def _fresh(interval,expires,policy):
    start,end,now=_time(interval['start']),_time(interval['end']),_time(policy['now'])
    b=policy['budgets']
    if start>end or (now-end).total_seconds()>b['max_age_seconds'] or (end-now).total_seconds()>b['max_clock_skew_seconds'] or _time(expires)<=now:raise SafeError('binding-mismatch')

def validate_capture_profile(raw):
    validate('Profile',raw)
    if raw['source']['openclaw_version']!=raw['target']['openclaw_version']:raise SafeError('profile-version-unaccepted')
    if raw['source']['identity_id']==raw['target']['identity_id']:raise SafeError('binding-mismatch')
    roots=raw['source']['roots'];ids=set();paths=[]
    for root in roots:
        path=safe_path(root['source_path'])
        if root['id'] in ids or path==path.parent or any(overlaps(path,p) for p in paths):raise SafeError('path-unsafe')
        ids.add(root['id']);paths.append(path)
    staging=safe_path(raw['staging_root'])
    if any(overlaps(staging,p) for p in paths):raise SafeError('path-unsafe')
    keys=set();resource_ids=set()
    for r in raw['resources']:
        key=(r['key']['root_id'],r['key']['path'])
        if key in keys or r['id'] in resource_ids or key[0] not in ids:raise SafeError('invalid-schema')
        keys.add(key);resource_ids.add(r['id'])
        native=r['disposition']=='native-db'
        if native != (r['database_type'] is not None) or native != (r['provider_id'] is not None):raise SafeError('invalid-schema')
        if r['database_type']=='agent' and r['agent_id'] is None or r['database_type']!='agent' and r['agent_id'] is not None:raise SafeError('invalid-schema')
        if native and r['provider_id']!=('trasporto-quarantine-sqlite-v1' if r['database_type']=='quarantine-schema2' else 'official-openclaw-v1'):raise SafeError('unknown-database')
    return copy.deepcopy(raw)

def _inventory_contract(profile,inventory):
    import unicodedata
    from .inventory import schema_contract
    rootids={r['id'] for r in inventory['roots']};keys=set();aliases=set();rules={r['id']:r for r in profile['resources']};expected_db=[]
    for e in inventory['entries']:
        k=e['key'];key=(k['root_id'],k['path']);alias=(key[0],unicodedata.normalize('NFC',key[1]).casefold())
        if key in keys or alias in aliases or key[0] not in rootids or e['kind']=='file' and e['nlink']!=1:raise SafeError('coverage-conflict')
        keys.add(key);aliases.add(alias)
        candidates=[r for r in rules.values() if r['key']['root_id']==key[0] and (key[1]==r['key']['path'] or key[1].startswith(r['key']['path']+'/'))]
        scaffold=[r for r in rules.values() if r['key']['root_id']==key[0] and r['key']['path'].startswith(key[1]+'/')]
        rule=max(candidates,key=lambda r:len(r['key']['path'])) if candidates else (sorted(scaffold,key=lambda r:r['id'])[0] if scaffold and e['kind']=='directory' else None)
        if rule is None or e['policy_rule_id']!=rule['id'] or e['required']!=rule['required'] or e['disposition']!=(rule['disposition'] if candidates else 'non-db-base'):raise SafeError('coverage-conflict')
        if e['kind']=='symlink' and (e['disposition']!='external' or e['link_payload_digest'] is None):raise SafeError('path-unsafe')
        if e['kind']!='symlink' and e['link_payload_digest'] is not None:raise SafeError('invalid-schema')
        native=e['kind']=='file' and e['disposition']=='native-db' and e['key']==rule['key']
        if e['database_id']!=(rule['id'] if native else None):raise SafeError('coverage-conflict')
        if native:expected_db.append({'database_id':rule['id'],'key':e['key'],'database_type':rule['database_type'],'agent_id':rule['agent_id'],'provider_id':rule['provider_id'],'schema_contract_digest':schema_contract(rule['database_type'],profile['source']['openclaw_version']),'required':rule['required']})
    if sorted(expected_db,key=lambda e:e['database_id'])!=inventory['databases']:raise SafeError('coverage-conflict')
    if any((r['key']['root_id'],r['key']['path']) not in keys for r in rules.values() if r['required']):raise SafeError('coverage-conflict')
    if inventory['directory_metadata_digest']!=digest([{'key':e['key'],'mode':e['mode']} for e in inventory['entries'] if e['kind']=='directory']):raise SafeError('coverage-conflict')

def plan_capture(profile,inventory,*,capabilities,policy):
    profile=validate_capture_profile(profile);validate('Inventory',inventory);validate('Policy',policy)
    _shape({'type':'array','items':{'$ref':'#/$defs/Capability'},'minItems':1,'maxItems':2},capabilities)
    if inventory['binding']!=policy['binding'] or inventory['roots']!=profile['source']['roots']:raise SafeError('binding-mismatch')
    _inventory_contract(profile,inventory)
    _fresh(inventory['observed'],policy['expires_at'],policy)
    if _time(policy['expires_at'])<=_time(policy['now']):raise SafeError('binding-mismatch')
    version=profile['source']['openclaw_version']; blockers=[]
    if any(e['kind']=='symlink' for e in inventory['entries']):blockers.append('capability-unaccepted')
    if version not in policy['allowed_releases']:blockers.append('profile-version-unaccepted')
    if version=='2026.10.9' and not any(r['sha256'] in policy['accepted_compatibility_digests'] for r in profile['compatibility_receipts']):blockers.append('profile-version-unaccepted')
    provider_map={c['provider_id']:c for c in capabilities}
    if len(provider_map)!=len(capabilities):raise SafeError('invalid-schema')
    for c in capabilities:
        allowed=OFFICIAL_ACTIONS if c['provider_id']=='official-openclaw-v1' else QUARANTINE_ACTIONS
        if len(set(c['allowed_actions']))!=len(c['allowed_actions']) or set(c['allowed_actions'])-allowed:raise SafeError('capability-unaccepted')
        if c['status']!='integration-passed' or c['release']!=version or c['capability_receipt']['sha256'] not in policy['accepted_capability_digests']:blockers.append('capability-unaccepted')
        try:_fresh(c['observed'],c['expires_at'],policy)
        except SafeError:blockers.append('capability-unaccepted')
        if c['provider_id']=='trasporto-quarantine-sqlite-v1' and c['approved_amendment_digest']!=policy['approved_amendment_digest']:blockers.append('capability-unaccepted')
        if version=='2026.10.9' and (c['package_compatibility_receipt'] is None or c['package_compatibility_receipt']['sha256'] not in policy['accepted_compatibility_digests']):blockers.append('profile-version-unaccepted')
    requirements=[];actions=[];dbids=set();dbkeys=set()
    def action(act,subject,provider):actions.append({'sequence':len(actions),'action':act,'subject_id':subject,'provider_id':provider})
    for db in sorted(inventory['databases'],key=lambda d:d['database_id']):
        key=(db['key']['root_id'],db['key']['path'])
        if db['database_id'] in dbids or key in dbkeys:raise SafeError('coverage-conflict')
        dbids.add(db['database_id']);dbkeys.add(key)
        cap=provider_map.get(db['provider_id'])
        need={'quarantine-capture','quarantine-verify','quarantine-restore'} if db['database_type']=='quarantine-schema2' else {'sqlite-create-'+db['database_type'],'sqlite-verify','sqlite-restore'}
        if cap is None or not need<=set(cap['allowed_actions']):blockers.append('capability-unaccepted')
        requirements.append({'database_id':db['database_id'],'provider_id':db['provider_id'],'source':db['key'],'restore':db['key'],'schema_contract_digest':db['schema_contract_digest']})
        action('native-capture',db['database_id'],db['provider_id']);action('native-verify',db['database_id'],db['provider_id'])
    official=provider_map.get('official-openclaw-v1')
    if official is None or not {'archive-create','archive-verify','archive-audit-restore','derive-non-db'}<=set(official['allowed_actions']):blockers.append('capability-unaccepted')
    for act in ['seal-native-generation','archive-create','archive-verify','archive-audit-restore','derive-non-db','reconcile-coverage','commit-capture-set']:action(act,'capture-set','official-openclaw-v1' if act.startswith('archive-') else 'kernel')
    for label in ('output_root','audit_root'):
        path=safe_path(policy[label])
        if any(overlaps(path,p) for p in policy['forbidden_roots']+[r['source_path'] for r in inventory['roots']]):raise SafeError('path-unsafe')
    if overlaps(policy['output_root'],policy['audit_root']):raise SafeError('path-unsafe')
    result={'schema':'trasporto-capture-plan-v1','binding':inventory['binding'],'profile_digest':digest(profile),'inventory_digest':digest(inventory),'policy_digest':digest(policy),'capabilities_digest':digest(capabilities),'requirements':requirements,'actions':actions,**{k:policy[k] for k in ('output_root','audit_root','forbidden_roots','budgets','execution_scope')},'observed_at':policy['now'],'expires_at':policy['expires_at'],'blockers':sorted(set(blockers)),'executed':False,'activation_allowed':False,'writers_started':[],'inputs':{'profile':profile,'inventory':inventory,'capabilities':capabilities,'policy':policy}}
    validate('Plan',result)
    return copy.deepcopy(result)

def verify_capture_plan(plan,*,trusted_digest):
    validate('Plan',plan)
    if digest(plan)!=trusted_digest:raise SafeError('binding-mismatch')
    inp=plan['inputs'];again=plan_capture(inp['profile'],inp['inventory'],capabilities=inp['capabilities'],policy=inp['policy'])
    if again!=plan:raise SafeError('binding-mismatch')
    return copy.deepcopy(plan)

class CaptureExecutionContext:
    """Constructor-bound current reader and independently trusted freeze observer.

    read_current itself is explicitly NOT authentication. Independent constructor
    checkpoint/head anchors plus full S03 registry verification establish the
    accepted local view. A JSON trusted=true field is never consulted.
    """
    def __init__(self,*,expected_binding,trusted_checkpoint,expected_head,current_reader,freeze_observer,clock,receipt_root,namespace_guard):
        validate('Binding',expected_binding)
        if not all(callable(f) for f in (current_reader,freeze_observer,clock,namespace_guard)):raise SafeError('capability-unaccepted')
        from .integrity import fields
        fields(expected_head,('commit_digest','snapshot_digest'))
        if any(not isinstance(v,str) or re.fullmatch('[a-f0-9]{64}',v) is None for v in expected_head.values()):raise SafeError('binding-mismatch')
        if digest(trusted_checkpoint)!=expected_binding['checkpoint_digest'] or trusted_checkpoint.get('epoch')!=expected_binding['epoch']:raise SafeError('binding-mismatch')
        self.binding=copy.deepcopy(expected_binding);self.checkpoint=copy.deepcopy(trusted_checkpoint);self.head=copy.deepcopy(expected_head)
        self.current_reader=current_reader;self.freeze_observer=freeze_observer;self.clock=clock;self.receipt_root=safe_path(receipt_root);self.namespace_guard=namespace_guard
    def check_current(self,expected_binding,phase,policy):
        from .authority import verify_registry
        from .integrity import fields
        if expected_binding!=self.binding:raise SafeError('binding-mismatch')
        now=self.clock();_shape(_DEFS['Policy']['properties']['now'],now)
        freshpolicy=dict(policy,now=now)
        _fresh({'start':policy['now'],'end':policy['now']},policy['expires_at'],freshpolicy)
        current=self.current_reader()
        if type(current) is not dict or len(canonical(current))>128*1024*1024 or current.get('head')!=self.head or current.get('checkpoint')!=self.checkpoint:raise SafeError('source-drift')
        verified=verify_registry(current['registry'],trusted_checkpoint=self.checkpoint)
        if not verified['current_snapshot_trusted'] or verified['epoch']!=expected_binding['epoch']:raise SafeError('source-drift')
        state=current['registry']['events'][-1]['state'];op=state['operation']
        if state['phase']!='FREEZING' or op is None or (op['id'],op['plan_digest'],op['source_identity_digest'],op['host_identity_digest'])!=(expected_binding['operation_id'],expected_binding['approved_plan_digest'],expected_binding['source_identity_digest'],expected_binding['target_identity_digest']):raise SafeError('binding-mismatch')
        result=self.freeze_observer(copy.deepcopy(expected_binding),phase)
        fields(result,('binding','observed','provenance_digest'));validate('Binding',result['binding']);validate('Interval',result['observed'])
        if result['binding']!=expected_binding or result['provenance_digest']!=expected_binding['freeze']['provenance_digest']:raise SafeError('source-drift')
        _fresh(result['observed'],policy['expires_at'],freshpolicy)
        return copy.deepcopy(result)

def capture_layers(plan,*,trusted_plan_digest,backends):
    plan=verify_capture_plan(plan,trusted_digest=trusted_plan_digest)
    if plan['blockers']:raise SafeError('capability-unaccepted')
    if type(backends) is not dict or set(backends)-PROVIDERS-{'execution_context'}:raise SafeError('capability-unaccepted')
    ctx=backends.get('execution_context')
    if type(ctx) is not CaptureExecutionContext:raise SafeError('capability-unaccepted')
    initial=ctx.check_current(plan['binding'],'initial',plan['inputs']['policy'])
    run=_start_capture(plan,backends,ctx)
    try:return _assemble_capture(plan,backends,run,initial)
    except OSError:raise SafeError('durability-unknown') from None

class _CaptureRun:
    def __init__(self,plan,execution):
        import time
        self.plan=copy.deepcopy(plan);self.execution=execution;self.inputs=plan['inputs'];self.inventory=self.inputs['inventory'];self.policy=self.inputs['policy'];self.budgets=plan['budgets'];self.release=self.inputs['profile']['source']['openclaw_version'];self.output_root=safe_path(plan['output_root']);self.audit_root=safe_path(plan['audit_root']);self.protected_roots=[r['source_path'] for r in self.inventory['roots']]+plan['forbidden_roots'];self.deadline=time.monotonic()+self.budgets['deadline_seconds']
    def tick(self):
        import time
        if time.monotonic()>self.deadline:raise SafeError('budget-exceeded')
    def remaining_budgets(self):
        import time
        self.tick();return dict(self.budgets,deadline_seconds=max(1,int(self.deadline-time.monotonic())))
    def capability(self,provider):
        return next(c for c in self.inputs['capabilities'] if c['provider_id']==provider)
    def database(self,dbid):
        return next(d for d in self.inventory['databases'] if d['database_id']==dbid)
    def source_path(self,key):
        return safe_path(next(r['source_path'] for r in self.inventory['roots'] if r['id']==key['root_id']))/key['path']
    def check_source(self,db):
        from .inventory import physical_identity
        path=self.source_path(db['key']);e=next(e for e in self.inventory['entries'] if e['key']==db['key'])
        if physical_identity(path)!=e['identity_digest']:raise SafeError('source-drift')
        if path.stat().st_size>self.budgets['max_source_bytes']:raise SafeError('budget-exceeded')
    def file(self,path):
        from .transport import _metadata
        self.tick();path=safe_path(path)
        if not contains(self.output_root,path,strict=True):raise SafeError('path-unsafe')
        return {'path':path.relative_to(self.output_root).as_posix(),**_metadata(path,self.budgets['max_artifact_bytes'])}
    def check_file(self,file):
        validate('File',file)
        if self.file(self.output_root/file['path'])!=file:raise SafeError('verification-failed')
    def directory(self,name):
        import os
        from .quarantine import _directory_sync
        relative(name);path=safe_path(self.output_root/name);path.mkdir(mode=0o700);_directory_sync(path);_directory_sync(path.parent);return path
    def write(self,name,value):
        from .integrity import exclusive_json
        from .quarantine import _directory_sync
        relative(name);path=self.output_root/name;exclusive_json(path,value);_directory_sync(path.parent);return self.file(path)
    def sync_tree(self,root):
        import os,stat
        from .quarantine import _directory_sync
        count=total=0
        def walk(path,depth):
            nonlocal count,total
            self.tick();info=path.lstat();count+=1
            if count>self.budgets['max_entries'] or depth>self.budgets['max_depth'] or info.st_uid!=os.getuid():raise SafeError('budget-exceeded')
            if stat.S_ISDIR(info.st_mode):
                with os.scandir(path) as es:names=sorted(e.name for e in es)
                for name in names:walk(path/name,depth+1)
                _directory_sync(path)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink==1:
                total+=info.st_size
                if total>self.budgets['max_scratch_bytes']:raise SafeError('budget-exceeded')
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
                try:os.fsync(fd)
                finally:os.close(fd)
            else:raise SafeError('path-unsafe')
        walk(safe_path(root),0);_directory_sync(safe_path(root).parent)


def _start_capture(plan,backends,execution):
    import os,shutil
    from .capture_backends import OfficialCaptureBackend
    from .quarantine import QuarantineCaptureBackend,_directory_sync
    from .transport import _metadata
    from .inventory import inventory
    from .integrity import contains
    required={'official-openclaw-v1'}|{r['provider_id'] for r in plan['requirements']}
    if set(backends)-{'execution_context'}!=required:raise SafeError('capability-unaccepted')
    for provider in required:
        expected=OfficialCaptureBackend if provider=='official-openclaw-v1' else QuarantineCaptureBackend
        if type(backends[provider]) is not expected:raise SafeError('capability-unaccepted')
    packet=safe_path(plan['binding']['packet']['canonical_path'])
    if _metadata(packet,MAX_DOCUMENT)['sha256']!=plan['binding']['packet']['sha256']:raise SafeError('binding-mismatch')
    inp=plan['inputs']
    if inventory(inp['profile'],binding=plan['binding'],policy=inp['policy'])!=inp['inventory']:raise SafeError('source-drift')
    for cap in inp['capabilities']:
        b=backends.get(cap['provider_id'])
        if b is None or (b.code_sha256,b.environment_digest,b.release,b.platform_contract_digest)!=(cap['backend_code_sha256'],cap['environment_digest'],cap['release'],cap['platform_contract_digest']):raise SafeError('capability-unaccepted')
        for file in [cap['capability_receipt'],cap['package_compatibility_receipt']]:
            if file is not None:
                path=safe_path(execution.receipt_root/file['path'])
                if not contains(execution.receipt_root,path,strict=True) or _metadata(path,MAX_DOCUMENT)!={k:file[k] for k in ('bytes','sha256')}:raise SafeError('capability-unaccepted')
    for name in ('output_root','audit_root'):
        path=safe_path(plan[name])
        if path.exists() or not path.parent.is_dir() or any(overlaps(path,p) for p in plan['forbidden_roots']+[r['source_path'] for r in inp['inventory']['roots']]):raise SafeError('path-unsafe')
        info=path.parent.stat()
        if info.st_uid!=os.getuid() or shutil.disk_usage(path.parent).free<plan['budgets']['max_scratch_bytes']:raise SafeError('budget-exceeded')
    if safe_path(plan['output_root']).parent.stat().st_dev!=safe_path(plan['audit_root']).parent.stat().st_dev:raise SafeError('durability-unknown')
    run=_CaptureRun(plan,execution);execution.namespace_guard(run.output_root.parent,None,'before-capture-publication')
    run.output_root.mkdir(mode=0o700);_directory_sync(run.output_root);_directory_sync(run.output_root.parent)
    for name in ('home','tmp','receipts'):run.directory(name)
    for name in ('config','state','cache'):run.directory('home/'+name)
    return run


def _assemble_capture(plan,backends,run,initial):
    import hashlib
    from .integrity import exclusive_json
    from .coverage import reconcile_layers
    from .capture_backends import derive_non_db
    entries=[];native_layer_entries=[];payloads=[];start=run.execution.clock();plan_digest=digest(plan)
    initialfile=run.write('freeze-initial.json',initial)
    for requirement in plan['requirements']:
        run.tick();backend=backends[requirement['provider_id']];db=run.database(requirement['database_id']);captured_at=run.execution.clock();capture=backend.capture_database(requirement,run);verified=backend.verify_database(capture,run)
        run.check_file(capture['artifact'])
        if capture['provider_manifest'] is not None:run.check_file(capture['provider_manifest'])
        source=next(e for e in run.inventory['entries'] if e['key']==db['key']);transformation='none-preserve-quarantine-schema2' if db['database_type']=='quarantine-schema2' else 'official-portable-sanitized';interval={'start':captured_at,'end':run.execution.clock()}
        receipt={'schema':'trasporto-native-verification-v1','binding':plan['binding'],'capture_plan_digest':plan_digest,'database_id':db['database_id'],'database_type':db['database_type'],'provider_id':db['provider_id'],'provider_capability_digest':digest(run.capability(db['provider_id'])),'source_identity_receipt_digest':source['identity_digest'],'artifact':capture['artifact'],'provider_manifest':capture['provider_manifest'],'observed':interval,'readback':verified['readback'],'source_transaction_digest':verified['source_transaction_digest'],'transformation':transformation,'status':'verified','activation_allowed':False,'writers_started':[]}
        validate('Verify',receipt);verifyfile=run.write('native-verify-'+db['database_id']+'.json',receipt)
        entry={'database_id':db['database_id'],'database_type':db['database_type'],'agent_id':db['agent_id'],'authority':'packet-native-sqlite-generation','source':db['key'],'restore':requirement['restore'],'source_identity_receipt_digest':source['identity_digest'],'provider_id':db['provider_id'],'capability_digest':digest(run.capability(db['provider_id'])),'schema_contract_digest':db['schema_contract_digest'],'artifact':capture['artifact'],'provider_manifest':capture['provider_manifest'],'verification':verifyfile,'capture_interval':interval,'transformation':transformation,'state':'raw_audit_only'}
        validate('NativeEntry',entry);entries.append(entry);payloads.append(capture['artifact'])
        native_layer_entries.append({'key':db['key'],'kind':'file','bytes':capture['artifact']['bytes'],'mode':source['mode'],'sha256':capture['artifact']['sha256'],'payload_path':capture['artifact']['path'],'link_target':None,'source_archive_member':None,'authority':'packet-native-sqlite-generation','database_id':db['database_id'],'base_entry_sha256':None,'policy_rule_id':source['policy_rule_id']})
    generation={'schema':'trasporto-native-generation-v1','binding':plan['binding'],'capture_plan_digest':plan_digest,'inventory_digest':plan['inventory_digest'],'entries':entries,'interval':{'start':start,'end':run.execution.clock()}}
    validate('Generation',generation);generationfile=run.write('native-generation.json',generation)
    official=backends['official-openclaw-v1'];archive_start=run.execution.clock();archive=official.create_archive(run);verifiedfile=official.verify_archive(archive,run);restorefile=official.restore_archive_audit(archive,run)
    created=archive['created'];root=relative(created['archiveRoot'])
    if len(root.parts)!=1:raise SafeError('path-unsafe')
    original=read_json(run.audit_root/root/'manifest.json',max_bytes=run.budgets['max_command_bytes'])
    if original.get('assets')!=[{k:a[k] for k in ('kind','sourcePath','archivePath')} for a in created['assets']]:raise SafeError('verification-failed')
    semantic,officialmanifest,materialized=derive_non_db(original,run,native_generation_sha256=generationfile['sha256'],archive_sha256=archive['artifact']['sha256'])
    layers=[]
    if native_layer_entries:
        native={'schema':'trasporto-layer-manifest-v1','binding':plan['binding'],'layer_id':'native-sqlite','kind':'native-sqlite','sequence':0,'native_generation_sha256':generationfile['sha256'],'official_archive_sha256':None,'entry_manifest_digest':digest(native_layer_entries),'entries':native_layer_entries,'payloads':payloads,'state':'raw_audit_only'};validate('Layer',native);layers.append(native)
    if semantic is not None:layers.append(semantic)
    layerrefs=[]
    for layer in layers:
        file=run.write('layer-'+layer['layer_id']+'.json',layer)
        layerrefs.append({'layer_id':layer['layer_id'],'kind':layer['kind'],'sequence':layer['sequence'],'filename':file['path'],'bytes':file['bytes'],'sha256':file['sha256'],'logical_roots':sorted({e['key']['root_id'] for e in layer['entries']}),'entry_manifest_digest':layer['entry_manifest_digest']})
    coverage=reconcile_layers(run.inventory,layers,policy=run.policy)
    if coverage['blockers']:raise SafeError('coverage-conflict')
    coveragefile=run.write('coverage.json',coverage)
    archive_descriptor={'artifact':archive['artifact'],'create_receipt':archive['create_receipt'],'verify_receipt':verifiedfile,'audit_restore_receipt':restorefile,'official_manifest':officialmanifest,'materialized_inventory':materialized,'interval':{'start':archive_start,'end':run.execution.clock()}}
    # All child bytes and audit tree are closed/durable before final current check.
    run.sync_tree(run.audit_root);run.sync_tree(run.output_root)
    final=run.execution.check_current(plan['binding'],'before-prepared-set',run.policy);finalfile=run.write('freeze-final.json',final)
    manifest={'schema':'trasporto-capture-set-v1','binding':plan['binding'],'capture_plan_digest':plan_digest,'inventory_digest':plan['inventory_digest'],'capabilities_digest':plan['capabilities_digest'],'provider_policy_digest':plan['policy_digest'],'freeze_receipts':[initialfile,finalfile],'native_generation':generationfile,'official_archive':archive_descriptor,'layers':layerrefs,'coverage_report':coveragefile,'capture_interval':{'start':start,'end':run.execution.clock()},'status':'complete','state':'raw_audit_only','activation_allowed':False,'writers_started':[]}
    validate('Set',manifest);run.write('capture-plan.json',plan);descriptor=run.write('capture-set.json',manifest);run.sync_tree(run.output_root);run.tick()
    verify_capture_set(manifest,trusted_digest=descriptor['sha256'],files=run.output_root,binding=plan['binding'],policy=run.policy)
    return {'manifest':manifest,'manifest_file':str(run.output_root/descriptor['path']),'manifest_sha256':descriptor['sha256'],'committed':False}


def _verify_native_join(entry,receipt,*,database,source,capability,capture_plan_digest,binding):
    validate('NativeEntry',entry);validate('Verify',receipt);validate('Database',database)
    if receipt['binding']!=binding or receipt['capture_plan_digest']!=capture_plan_digest:raise SafeError('binding-mismatch')
    for key in ('database_id','database_type','agent_id','provider_id','schema_contract_digest'):
        if entry[key]!=database[key]:raise SafeError('binding-mismatch')
    if entry['source']!=database['key'] or entry['restore']!=database['key'] or entry['source_identity_receipt_digest']!=source['identity_digest'] or source['database_id']!=database['database_id']:raise SafeError('binding-mismatch')
    if entry['capability_digest']!=digest(capability) or receipt['provider_capability_digest']!=entry['capability_digest']:raise SafeError('binding-mismatch')
    for key in ('database_id','database_type','provider_id','source_identity_receipt_digest','artifact','provider_manifest','transformation'):
        if receipt[key]!=entry[key]:raise SafeError('binding-mismatch')
    if receipt['observed']!=entry['capture_interval']:raise SafeError('binding-mismatch')
    quarantine=database['database_type']=='quarantine-schema2'
    if receipt['readback']['scope']!=('quarantine-schema2-all-rows' if quarantine else 'official-owner-schema-and-declared-probes'):raise SafeError('binding-mismatch')
    if quarantine:
        if receipt['source_transaction_digest']!=digest(receipt['readback']) or receipt['readback']['schema_digest']!=database['schema_contract_digest']:raise SafeError('binding-mismatch')
    elif receipt['source_transaction_digest'] is not None:raise SafeError('binding-mismatch')

def verify_capture_set(manifest,*,trusted_digest,files,binding,policy):
    from .transport import _metadata
    from .integrity import contains
    from .coverage import reconcile_layers
    import time,os,stat
    root=safe_path(files);validate('Set',manifest);validate('Binding',binding);validate('Policy',policy)
    info=root.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o700 or info.st_uid!=os.getuid():raise SafeError('path-unsafe')
    deadline=time.monotonic()+policy['budgets']['deadline_seconds'];seen_files={};total_bytes=0
    def tick():
        if time.monotonic()>deadline:raise SafeError('budget-exceeded')

    if manifest['binding']!=binding or policy['binding']!=binding:raise SafeError('binding-mismatch')
    if _metadata(root/'capture-set.json',MAX_DOCUMENT)['sha256']!=trusted_digest or read_json(root/'capture-set.json')!=manifest:raise SafeError('binding-mismatch')
    def checked(file,kind=None):
        nonlocal total_bytes
        tick();validate('File',file);path=safe_path(root/file['path'])
        prior=seen_files.get(file['path'])
        if prior is not None and prior!=file:raise SafeError('coverage-conflict')
        if prior is None:
            total_bytes+=file['bytes'];seen_files[file['path']]=file
            if total_bytes>policy['budgets']['max_scratch_bytes'] or len(seen_files)>policy['budgets']['max_entries']:raise SafeError('budget-exceeded')

        if not contains(root,path,strict=True) or _metadata(path,policy['budgets']['max_artifact_bytes'])!={k:file[k] for k in ('bytes','sha256')}:raise SafeError('verification-failed')
        value=read_json(path,max_bytes=MAX_DOCUMENT) if kind else None
        if kind:validate(kind,value)
        tick();return value
    plan=read_json(root/'capture-plan.json');validate('Plan',plan)
    if digest(plan)!=manifest['capture_plan_digest'] or plan['binding']!=binding or plan['inputs']['policy']!=policy:raise SafeError('binding-mismatch')
    # Recompute trusted plan projections without demanding fresh output paths.
    verify_capture_plan(plan,trusted_digest=manifest['capture_plan_digest'])
    for field,parent in [('inventory_digest','inventory_digest'),('capabilities_digest','capabilities_digest'),('provider_policy_digest','policy_digest')]:
        if manifest[field]!=plan[parent]:raise SafeError('binding-mismatch')
    def interval_inside(inner,outer):
        if not _time(outer['start'])<=_time(inner['start'])<=_time(inner['end'])<=_time(outer['end']):raise SafeError('binding-mismatch')
    interval_inside(manifest['official_archive']['interval'],manifest['capture_interval'])
    generation=checked(manifest['native_generation'],'Generation')
    interval_inside(generation['interval'],manifest['capture_interval'])
    if _time(generation['interval']['end'])>_time(manifest['official_archive']['interval']['start']):raise SafeError('binding-mismatch')

    if generation['binding']!=binding or generation['capture_plan_digest']!=manifest['capture_plan_digest'] or generation['inventory_digest']!=plan['inventory_digest']:raise SafeError('binding-mismatch')
    requirement={r['database_id']:r for r in plan['requirements']};seen=set();native_keys={};filepaths=set()
    for entry in generation['entries']:
        dbid=entry['database_id']
        if dbid in seen or dbid not in requirement:raise SafeError('coverage-conflict')
        seen.add(dbid);r=requirement[dbid]
        if (entry['source'],entry['restore'],entry['provider_id'],entry['schema_contract_digest'])!=(r['source'],r['restore'],r['provider_id'],r['schema_contract_digest']):raise SafeError('binding-mismatch')
        receipt=checked(entry['verification'],'Verify');checked(entry['artifact'])
        database=next(d for d in plan['inputs']['inventory']['databases'] if d['database_id']==dbid)
        source=next(e for e in plan['inputs']['inventory']['entries'] if e['key']==database['key'])
        capability=next(c for c in plan['inputs']['capabilities'] if c['provider_id']==database['provider_id'])
        _verify_native_join(entry,receipt,database=database,source=source,capability=capability,capture_plan_digest=manifest['capture_plan_digest'],binding=binding)
        interval_inside(entry['capture_interval'],generation['interval'])
        if entry['provider_manifest'] is not None:
            checked(entry['provider_manifest'])
            from .capture_backends import _official_manifest
            original=_official_manifest(read_json(root/entry['provider_manifest']['path']),database)
            if (original['artifact']['sha256'],original['artifact']['sizeBytes'])!=(entry['artifact']['sha256'],entry['artifact']['bytes']) or (Path(entry['provider_manifest']['path']).parent/original['artifact']['path']).as_posix()!=entry['artifact']['path']:raise SafeError('binding-mismatch')

        for k in ('binding','capture_plan_digest'):
            if receipt[k]!=generation[k]:raise SafeError('binding-mismatch')
        for k in ('database_id','database_type','provider_id','artifact','provider_manifest','source_identity_receipt_digest','transformation'):
            if receipt[k]!=entry[k]:raise SafeError('binding-mismatch')
        if receipt['provider_capability_digest']!=entry['capability_digest']:raise SafeError('binding-mismatch')
        native_keys[(entry['restore']['root_id'],entry['restore']['path'])]=entry
        if entry['artifact']['path'] in filepaths:raise SafeError('coverage-conflict')
        filepaths.add(entry['artifact']['path'])
    if seen!=set(requirement):raise SafeError('coverage-conflict')
    for file in manifest['freeze_receipts']:
        checked(file);value=read_json(root/file['path'])
        fields(value,('binding','observed','provenance_digest'));validate('Interval',value['observed']);_fresh(value['observed'],policy['expires_at'],dict(policy,now=manifest['capture_interval']['end']))
        if value.get('binding')!=binding or value.get('provenance_digest')!=binding['freeze']['provenance_digest']:raise SafeError('binding-mismatch')
    for k,file in manifest['official_archive'].items():
        if k!='interval':checked(file)
    layers=[]
    for ref in manifest['layers']:
        layer=checked({'path':ref['filename'],'bytes':ref['bytes'],'sha256':ref['sha256']},'Layer')
        if any(layer[k]!=ref[k] for k in ('layer_id','kind','sequence','entry_manifest_digest')) or sorted({e['key']['root_id'] for e in layer['entries']})!=ref['logical_roots']:raise SafeError('binding-mismatch')
        if layer['binding']!=binding or layer['native_generation_sha256']!=manifest['native_generation']['sha256'] or layer['kind']=='non-db-semantic' and layer['official_archive_sha256']!=manifest['official_archive']['artifact']['sha256']:raise SafeError('binding-mismatch')
        payloadmap={f['path']:f for f in layer['payloads']}
        if len(payloadmap)!=len(layer['payloads']):raise SafeError('coverage-conflict')
        used=set()
        for e in layer['entries']:
            if e['kind']=='file':
                file=payloadmap.get(e['payload_path'])
                if file is None or (file['sha256'],file['bytes'])!=(e['sha256'],e['bytes']):raise SafeError('verification-failed')
                checked(file);used.add(e['payload_path'])
                if layer['kind']=='native-sqlite':
                    native=native_keys.get((e['key']['root_id'],e['key']['path']))
                    if native is None or native['artifact']!=file or native['database_id']!=e['database_id']:raise SafeError('binding-mismatch')
                elif file['path'] in filepaths:raise SafeError('coverage-conflict')
        if set(payloadmap)!=used:raise SafeError('coverage-conflict')
        layers.append(layer)
    coverage=checked(manifest['coverage_report'],'Coverage');again=reconcile_layers(plan['inputs']['inventory'],layers,policy=policy)
    if coverage!=again or not coverage['source_coverage_complete'] or coverage['blockers']:raise SafeError('coverage-conflict')
    return copy.deepcopy(coverage)
