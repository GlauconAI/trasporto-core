"""Closed fixture contracts and exact current-field relocation; no live backend."""
import copy,hashlib,os,re,stat,time
from pathlib import Path
from .integrity import SafeError,canonical,digest,json_copy,bytes_digest,iter_deadline,fields,relative,safe_path,contains,overlaps,read_json
from . import capture,layers,evidence,operator

_DEFS=read_json(Path(__file__).parent/'schemas/s06-common.schema.json')['$defs']
_MAX=8*1024*1024

def _deadline_check(deadline):
 if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')

def _budget_record(value,*path):
 for key in path:
  if type(value) is not dict or key not in value:raise SafeError('invalid-schema')
  value=value[key]
 if type(value) is not dict:raise SafeError('invalid-schema')
 return value

def _operation_deadline(started,*budgets,deadline=None):
 # Only exact bounded scalar extraction precedes recursive validation. This is
 # allocation, never schema/authority admission; full records are still checked.
 for b,key in budgets:
  if type(b) is not dict or key not in b or type(b[key]) is not int or not 1<=b[key]<=3600:raise SafeError('invalid-schema')
  candidate=started+b[key];deadline=candidate if deadline is None else min(deadline,candidate)
 _deadline_check(deadline);return deadline

def _node(schema,value,depth=0,deadline=None):
 _deadline_check(deadline)
 if depth>64:raise SafeError('invalid-schema')
 if '$ref' in schema:
  path,part=schema['$ref'].split('#');name=part.split('/')[-1]
  if path=='capture-common.schema.json':
   if deadline is None:capture.validate(name,value)
   else:_node(layers._resolve(capture._DEFS[name],domain='capture',deadline=deadline),value,depth+1,deadline)
   _deadline_check(deadline);return
  if path=='restore-common.schema.json':
   if deadline is None:layers.validate(name,value)
   else:
    if name not in layers._SHAPES:layers._SHAPES[name]=layers._resolve(layers._RESTORE[name],deadline=deadline)
    _node(layers._SHAPES[name],value,depth+1,deadline)
   _deadline_check(deadline);return
  if path or name not in _DEFS:raise SafeError('invalid-schema')
  return _node(_DEFS[name],value,depth+1,deadline)
 if 'anyOf' in schema:
  for sub in iter_deadline(schema['anyOf'],deadline):
   try:_node(sub,value,depth+1,deadline);return
   except SafeError:
    _deadline_check(deadline)
  raise SafeError('invalid-schema')
 # Existing accepted strict type, scalar, const, enum and lexical validators.
 capture._shape({k:v for k,v in iter_deadline(schema.items(),deadline) if k not in ('properties','items','additionalProperties','propertyNames','anyOf')},value);_deadline_check(deadline)
 if type(value) is dict:
  props=schema.get('properties',{});extra=set(value)-set(props)
  if schema.get('additionalProperties') is False and extra:raise SafeError('invalid-schema')
  if not schema.get('minProperties',0)<=len(value)<=schema.get('maxProperties',100000):raise SafeError('invalid-schema')
  for key,v in iter_deadline(value.items(),deadline):
   if type(key) is not str:raise SafeError('invalid-schema')
   if 'propertyNames' in schema:_node(schema['propertyNames'],key,depth+1,deadline)
   if key in props:_node(props[key],v,depth+1,deadline)
   elif type(schema.get('additionalProperties')) is dict:_node(schema['additionalProperties'],v,depth+1,deadline)
   elif not extra:pass
   else:raise SafeError('invalid-schema')
 if type(value) is list:
  for v in iter_deadline(value,deadline):_node(schema['items'],v,depth+1,deadline)

def validate(name,value,*,_deadline=None,_guard_in_worker=False):
 _deadline_check(_deadline)
 if name not in _DEFS or len(canonical(value,_deadline=_deadline))>_MAX:raise SafeError('invalid-schema')
 _node(_DEFS[name],value,deadline=_deadline)
 if name=='Budget':
  if value['command_seconds']>value['total_seconds'] or value['total_seconds']>3600 or value['max_document_bytes']>_MAX or value['max_total_input_bytes']>64*_MAX:raise SafeError('budget-exceeded')
 if name=='BindingRefs':
  b=value['binding']
  if (value['packet_digest'],value['checkpoint_digest'],value['freeze_policy_digest'],value['freeze_watermark_digest'])!=(b['packet']['sha256'],b['checkpoint_digest'],b['freeze']['policy_digest'],digest(b['freeze']['watermark'],_deadline=_deadline)):raise SafeError('binding-mismatch')
 if name=='EnvironmentProof':
  payload={'node-capability':'NodeCapability','compatibility':'Compatibility','reauth':'ReauthProof','context':'ContextProof','provenance':'ProvenanceProof','external':'ExternalProof'}[value['kind']];validate(payload,value['payload'],_deadline=_deadline)
 if name=='Restored' and not _guard_in_worker:operator._inputs(value['expected_guard'])
 _deadline_check(_deadline);return value

def _unique(items,key,*,deadline=None):
 result={}
 for item in iter_deadline(items,deadline):
  k=key(item)
  if k in result:raise SafeError('duplicate-record')
  result[k]=item
 return result

def _complete_keys(readback,deadline=None):
 left=readback['required_keys'];right=readback['verified_keys'];a=_unique(left,lambda x:(x['root_id'],x['path']),deadline=deadline);b=_unique(right,lambda x:(x['root_id'],x['path']),deadline=deadline);return set(a)==set(b)


def _pointer(value,pointer,deadline=None):
 if type(pointer) is not str or not pointer.startswith('/') or re.search(r'~(?![01])',pointer):raise SafeError('invalid-pointer')
 parts=[p.replace('~1','/').replace('~0','~') for p in iter_deadline(pointer[1:].split('/'),deadline)]
 if any(not p or p=='-' for p in iter_deadline(parts,deadline)):raise SafeError('invalid-pointer')
 current=value
 for part in iter_deadline(parts[:-1],deadline):
  if type(current) is dict and part in current:current=current[part]
  elif type(current) is list and re.fullmatch(r'0|[1-9][0-9]*',part) and int(part)<len(current):current=current[int(part)]
  else:raise SafeError('invalid-pointer')
 key=parts[-1]
 if type(current) is list:
  if re.fullmatch(r'0|[1-9][0-9]*',key) is None or int(key)>=len(current):raise SafeError('invalid-pointer')
  key=int(key)
 elif type(current) is not dict or key not in current:raise SafeError('invalid-pointer')
 return current,key,parts

def _absolute_fields(value,prefix='',deadline=None):
 if type(value) is dict:
  for key,v in iter_deadline(value.items(),deadline):yield from _absolute_fields(v,prefix+'/'+key.replace('~','~0').replace('/','~1'),deadline=deadline)
 elif type(value) is list:
  for i,v in iter_deadline(enumerate(value),deadline):yield from _absolute_fields(v,prefix+'/'+str(i),deadline=deadline)
 elif type(value) is str and value.startswith('/'):yield prefix,value

def _work_bound(value,b,deadline=None):
 _deadline_check(deadline)
 validate('Budget',b,_deadline=deadline);data=canonical(value,_deadline=deadline);_deadline_check(deadline)
 if len(data)>min(b['max_total_input_bytes'],b['max_memory_bytes']//4,b['max_scratch_bytes']//2):raise SafeError('budget-exceeded')
 stack=[(value,0)];count=0
 while (_deadline_check(deadline) is None and (stack)):
  _deadline_check(deadline)
  item,depth=stack.pop();count+=1
  if depth>b['max_depth'] or count>b['max_items']:raise SafeError('budget-exceeded')
  if type(item) is dict:stack.extend((v,depth+1) for v in iter_deadline(item.values(),deadline))
  elif type(item) is list:stack.extend((v,depth+1) for v in iter_deadline(item,deadline))
 return data

def _profile(profile,deadline=None):
 _deadline_check(deadline)
 validate('MachineProfile',profile,_deadline=deadline);validate('BindingRefs',profile['binding_refs'],_deadline=deadline);b=profile['budgets'];_work_bound(profile,b,deadline)
 source=_unique(profile['source_roots'],lambda r:r['root_id'],deadline=deadline);target=_unique(profile['final_roots'],lambda r:r['root_id'],deadline=deadline)
 if set(source)!=set(target):raise SafeError('coverage-conflict')
 roots=[*source.values(),*target.values()];paths=[]
 for root in iter_deadline(roots,deadline):
  path=safe_path(root['path'],_deadline=deadline)
  if path==path.parent or len(str(path).encode())>b['max_path_bytes'] or any(overlaps(path,p,_deadline=deadline) for p in iter_deadline(paths,deadline)):raise SafeError('path-unsafe')
  paths.append(path)
  from .inventory import physical_identity
  if root['parent_identity_digest']!=physical_identity(path.parent) or root['filesystem_id']!=digest({'device':path.parent.stat().st_dev},_deadline=deadline):raise SafeError('binding-mismatch')
 for group,host in iter_deadline([(source,'source_identity_digest'),(target,'target_identity_digest')],deadline):
  if any(r['host_identity_digest']!=profile['binding_refs']['binding'][host] for r in iter_deadline(group.values(),deadline)):raise SafeError('binding-mismatch')
 return source,target

def plan_relocation(documents,rules,*,machine_profile):
 started=time.monotonic()
 try:budget=_budget_record(machine_profile,'budgets')
 except (KeyError,TypeError):raise SafeError('invalid-schema') from None
 deadline=_operation_deadline(started,(budget,'total_seconds'))
 return _plan_relocation(documents,rules,machine_profile=machine_profile,deadline=deadline)

def _plan_relocation(documents,rules,*,machine_profile,deadline=None):
 _deadline_check(deadline)
 raw={'documents':documents,'rules':rules,'machine_profile':machine_profile};validate('RelocationInputs',raw,_deadline=deadline);source,target=_profile(machine_profile,deadline=deadline);b=machine_profile['budgets'];_work_bound(raw,b,deadline)
 docs=_unique(documents,lambda d:d['document_id'],deadline=deadline);_unique(rules,lambda r:r['rule_id'],deadline=deadline);critical=machine_profile['critical_documents']
 if len(set(critical))!=len(critical) or set(critical)!=set(docs):raise SafeError('coverage-conflict')
 protected={(e['root_id'],e['relative_path']) for e in iter_deadline(machine_profile['protected_entries'],deadline)};stable=_unique(machine_profile['stable_identity_fields'],lambda x:(x['document_id'],x['pointer']),deadline=deadline);preserved=_unique(machine_profile['preserved_paths'],lambda x:(x['document_id'],x['pointer']),deadline=deadline);seen={};changes=[]
 for d in iter_deadline(documents,deadline):
  _deadline_check(deadline)
  if d['root_id'] not in source or (d['root_id'],d['relative_path']) in protected or d['bytes']>b['max_document_bytes'] or len(canonical(d['content'],_deadline=deadline))>b['max_document_bytes']:raise SafeError('path-unsafe')
 for item in iter_deadline(stable.values(),deadline):
  _deadline_check(deadline)
  if item['document_id'] not in docs:raise SafeError('coverage-conflict')
  parent,key,_=_pointer(docs[item['document_id']]['content'],item['pointer'],deadline=deadline)
  if digest(parent[key],_deadline=deadline)!=item['before_value_sha256']:raise SafeError('binding-mismatch')
 for rule in iter_deadline(rules,deadline):
  _deadline_check(deadline)
  did=rule['document_id']
  if did not in docs or rule['source_root_id'] not in source or rule['target_root_id'] not in target:raise SafeError('binding-mismatch')
  d=docs[did];parent,key,parts=_pointer(d['content'],rule['pointer'],deadline=deadline);value=parent[key]
  if type(value) is not str or not value.startswith('/') or d['sha256']!=rule['before_document_sha256'] or digest(value,_deadline=deadline)!=rule['before_value_sha256']:raise SafeError('binding-mismatch')
  if any(parts[:len(previous)]==previous or previous[:len(parts)]==parts for previous in iter_deadline(seen.get(did,[]),deadline)) or (did,rule['pointer']) in stable:raise SafeError('overlapping-pointer')
  seen.setdefault(did,[]).append(parts);old=safe_path(source[rule['source_root_id']]['path'],_deadline=deadline);new=safe_path(target[rule['target_root_id']]['path'],_deadline=deadline);actual=safe_path(value,_deadline=deadline)
  if not contains(old,actual,_deadline=deadline):raise SafeError('path-unsafe')
  after=str(new/actual.relative_to(old))
  if len(after.encode())>b['max_path_bytes']:raise SafeError('budget-exceeded')
  changes.append({k:rule[k] for k in iter_deadline(('rule_id','document_id','pointer','before_document_sha256','before_value_sha256'),deadline)}|{'after_value_sha256':digest(after,_deadline=deadline),'before_value':value,'after_value':after})
 selected={(c['document_id'],c['pointer']) for c in iter_deadline(changes,deadline)}
 for d in iter_deadline(documents,deadline):
  _deadline_check(deadline)
  for pointer,value in iter_deadline(_absolute_fields(d['content'],deadline=deadline),deadline):
   _deadline_check(deadline)
   key=(d['document_id'],pointer)
   if key in selected:continue
   item=preserved.get(key)
   if item is None or item['root_id'] not in target or digest(value,_deadline=deadline)!=item['before_value_sha256'] or not contains(target[item['root_id']]['path'],safe_path(value,_deadline=deadline),_deadline=deadline):raise SafeError('unknown-critical-path')
 # A preserved declaration is exact, not an unused blanket exemption.
 if set(preserved)-{(d['document_id'],p) for d in iter_deadline(documents,deadline) for p,v in iter_deadline(_absolute_fields(d['content'],deadline=deadline),deadline)}:raise SafeError('coverage-conflict')
 out={'schema':'trasporto-relocation-plan-v1','inputs':json_copy(raw,_deadline=deadline),'input_digests':{k:digest(v,_deadline=deadline) for k,v in iter_deadline(raw.items(),deadline)},'changes':changes,'findings':[],'blockers':[]};validate('RelocationPlan',out,_deadline=deadline);return out




def _tree_snapshot(root,b,deadline):
 """Exact no-follow fixture tree; content and inode vectors remain separate."""
 from .transport import _metadata,OwnedTree
 root=safe_path(root,_deadline=deadline);device=root.stat().st_dev;entries=[];identities={};total=0
 def walk(path,rel,depth):
  nonlocal total
  if time.monotonic()>=deadline or depth>b['max_depth'] or len(entries)>=b['max_items']:raise SafeError('budget-exceeded')
  if 'max_path_bytes' in b and len(str(path).encode())>b['max_path_bytes']:raise SafeError('budget-exceeded')
  s=path.lstat()
  if s.st_uid!=os.getuid() or s.st_dev!=device:raise SafeError('path-unsafe')
  record={'path':rel,'mode':stat.S_IMODE(s.st_mode)}
  if record['mode']>0o777:raise SafeError('path-unsafe')
  identities[rel]=list(OwnedTree.identity(path))
  if stat.S_ISDIR(s.st_mode):
   record.update(kind='directory',bytes=0,sha256=None,link_target=None);entries.append(record)
   names=[]
   with os.scandir(path) as scan:
    for entry in iter_deadline(scan,deadline):
     if time.monotonic()>=deadline or len(entries)+len(names)>=b['max_items']:raise SafeError('budget-exceeded')
     names.append(entry.name)
   names.sort()
   aliases=set()
   import unicodedata
   for name in iter_deadline(names,deadline):
    key=unicodedata.normalize('NFC',name).casefold()
    if key in aliases:raise SafeError('path-unsafe')
    aliases.add(key);walk(path/name,name if not rel else rel+'/'+name,depth+1)
  elif stat.S_ISREG(s.st_mode):
   if s.st_nlink!=1:raise SafeError('path-unsafe')
   remaining=b['max_output_bytes']-total
   if s.st_size>remaining:raise SafeError('budget-exceeded')
   m=_metadata(path,remaining,deadline=deadline);total+=m['bytes'];record.update(kind='file',**m,link_target=None);entries.append(record)
  elif stat.S_ISLNK(s.st_mode):
   if s.st_nlink!=1:raise SafeError('path-unsafe')
   if s.st_size>b['max_output_bytes']-total:raise SafeError('budget-exceeded')
   target=os.readlink(path);total+=len(target.encode())
   if '\x00' in target:raise SafeError('path-unsafe')
   if len(target.encode())!=s.st_size:raise SafeError('source-drift')
   record.update(kind='symlink',bytes=len(target.encode()),sha256=bytes_digest(target.encode(),_deadline=deadline),link_target=target);entries.append(record)
  else:raise SafeError('path-unsafe')
  if total>b['max_output_bytes']:raise SafeError('budget-exceeded')
 walk(root,'',0);return {'entries':entries,'identities':identities,'total_bytes':total}


def _copy_snapshot(source,tree,snapshot,b,deadline):
 from .transport import _metadata
 for entry in iter_deadline(snapshot['entries'],deadline):
  rel=entry['path']
  if not rel:continue
  if time.monotonic()>=deadline:raise SafeError('budget-exceeded')
  path=tree.root/rel
  if entry['kind']=='directory':tree.mkdir(rel)
  elif entry['kind']=='file':tree.copy_file(rel,source/rel,limit=b['max_output_bytes'],deadline=deadline);os.chmod(path,entry['mode']);_deadline_check(deadline)
  else:
   if path.parent!=tree.root:tree.mkdir(path.parent.relative_to(tree.root).as_posix())
   if os.readlink(source/rel)!=entry['link_target']:raise SafeError('source-drift')
   os.symlink(entry['link_target'],path);_deadline_check(deadline);tree.register(path)
 # Preserve the actual safe directory modes after children are copied.
 for entry in iter_deadline(sorted(snapshot['entries'],key=lambda e:len(e['path'].split('/')),reverse=True),deadline):
  if entry['kind']=='directory':os.chmod(tree.root/entry['path'],entry['mode']);_deadline_check(deadline)
 tree.check(deadline=deadline)


class RelocationStaging:
 """Operator-selected temporary fixture context; no serialized execution switch."""
 def __init__(self,*,sandbox,output_root,restore_plan,restore_result,trusted_files,capture_context,capture_policy,git_backend=None,fault=None):
  import tempfile
  from .restore import verify_restore_plan
  from .transport import _metadata
  from .inventory import physical_identity
  self.sandbox=safe_path(sandbox);self.output=safe_path(output_root)
  if not self.sandbox.is_dir() or not contains(safe_path(Path(tempfile.gettempdir()).resolve()),self.sandbox,strict=True) or self.sandbox.stat().st_uid!=os.getuid() or self.sandbox.stat().st_mode&0o077 or not contains(self.sandbox,self.output,strict=True) or self.output.parent!=self.sandbox:raise SafeError('path-unsafe')
  if type(capture_context) is not capture.CaptureExecutionContext:raise SafeError('capability-unaccepted')
  self.capture=capture_context;self.capture_policy=copy.deepcopy(capture_policy);capture.validate('Policy',capture_policy);self.git=git_backend;self.plan=verify_restore_plan(restore_plan,trusted_digest=digest(restore_plan));layers.validate('Result',restore_result);self.result=copy.deepcopy(restore_result)
  values=[self.plan,self.result];selected=[];self.source=safe_path(self.plan['inputs']['policy']['output_root']);self.selected_runtime={}
  if type(trusted_files) is not list or not 2<=len(trusted_files)<=100000:raise SafeError('binding-mismatch')
  for item in trusted_files:
   validate('FileTrust',item);p=Path(item['path']);safe_path(p.parent)
   if contains(self.source,p.parent):
    self.selected_runtime[str(p)]=item['sha256'];continue
   if _metadata(p,capture.MAX_DOCUMENT)['sha256']!=item['sha256']:raise SafeError('binding-mismatch')
   selected.append(read_json(p))
  if sorted(map(digest,selected))!=sorted(map(digest,values)):raise SafeError('binding-mismatch')
  receipt=self.result['receipt'];policy=self.plan['inputs']['policy']
  if receipt['restore_plan_digest']!=digest(self.plan) or receipt['binding']!=self.plan['binding'] or self.plan['binding']!=capture_context.binding or receipt['readback']['blockers'] or not _complete_keys(receipt['readback']) or self.plan['blockers']:raise SafeError('binding-mismatch')
  if digest(capture_policy)!=self.plan['inputs']['manifest']['capture_set']['document']['provider_policy_digest']:raise SafeError('binding-mismatch')
  protected=[policy[k] for k in ('input_root','output_root','scratch_parent')]+policy['forbidden_roots']
  if any(overlaps(self.sandbox,p) for p in protected):raise SafeError('path-unsafe')
  self.source=safe_path(policy['output_root'])
  if overlaps(self.source,self.sandbox) or receipt['output_root_identity_digest']!=physical_identity(self.source):raise SafeError('path-unsafe')
  self.parent_identity=physical_identity(self.sandbox);self.source_identity=physical_identity(self.source);self.fault=fault;self.deadline=None;self.budgets=None;self.before=None
 def tick(self,phase,stage=None):
  from .inventory import physical_identity
  from .layers import check_packet
  if self.deadline is None or time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
  if physical_identity(self.sandbox)!=self.parent_identity or physical_identity(self.source)!=self.source_identity:raise SafeError('source-drift')
  check_packet(self.plan['binding'],deadline=self.deadline)
  from .s06_validation import _check_current
  _check_current(self.capture,self.plan['binding'],phase,self.capture_policy,deadline=self.deadline,budgets=self.budgets,restore_budget=self.plan['inputs']['policy']['budgets'])
  if self.before is not None and _tree_snapshot(self.source,self.budgets,self.deadline)!=self.before:raise SafeError('source-drift')
  if self.fault:self.fault(stage,phase)
  if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')


def apply_relocation(plan,*,expected_inputs,staging):
 started=time.monotonic()
 from .transport import OwnedTree,_metadata
 from .inventory import physical_identity
 from . import quarantine
 from .archive import _publish
 if type(staging) is not RelocationStaging:raise SafeError('capability-unaccepted')
 deadline=started+min(staging.plan['inputs']['policy']['budgets']['total_seconds'],staging.capture_policy['budgets']['deadline_seconds']);_deadline_check(deadline)
 try:selected_budget=_budget_record(plan,'inputs','machine_profile','budgets')
 except (KeyError,TypeError):raise SafeError('invalid-schema') from None
 deadline=_operation_deadline(started,(selected_budget,'total_seconds'),deadline=deadline);validate('Budget',selected_budget,_deadline=deadline)
 validate('RelocationPlan',plan,_deadline=deadline);validate('RelocationExpected',expected_inputs,_deadline=deadline)
 if type(staging) is not RelocationStaging or digest(plan,_deadline=deadline)!=expected_inputs['trusted_plan_digest']:raise SafeError('binding-mismatch')
 expected=_plan_relocation(expected_inputs['documents'],expected_inputs['rules'],machine_profile=expected_inputs['machine_profile'],deadline=deadline)
 if expected!=plan or plan['blockers']:raise SafeError('binding-mismatch')
 profile=plan['inputs']['machine_profile'];b=profile['budgets'];native=staging.plan['inputs']['policy']['budgets'];b=json_copy(b,_deadline=deadline)
 for key,old in iter_deadline([('max_output_bytes','max_output_bytes'),('max_scratch_bytes','max_scratch_bytes'),('max_memory_bytes','max_memory_bytes'),('max_items','max_entries'),('max_depth','max_depth'),('total_seconds','total_seconds'),('command_seconds','command_seconds'),('max_log_bytes','max_command_stdout')],deadline):b[key]=min(b[key],native[old])
 if profile['binding_refs']['binding']!=staging.plan['binding'] or profile['binding_refs']['capture_set_digest']!=staging.plan['inputs']['policy']['trusted_capture_set_sha256']:raise SafeError('binding-mismatch')
 staging.budgets=b;staging.deadline=deadline;staging.tick('before-relocation-write');staging.before=_tree_snapshot(staging.source,b,staging.deadline)
 if {str(staging.source/e['path']):e['sha256'] for e in iter_deadline(staging.before['entries'],deadline) if e['kind']!='directory'}!=staging.selected_runtime:raise SafeError('binding-mismatch')
 _verify_original_restore(staging)
 if staging.output.exists():raise SafeError('path-unsafe')
 mapping={m['root_id']:m['staging_relative'] for m in iter_deadline(staging.plan['inputs']['policy']['root_map'],deadline)};expected_entries=json_copy(staging.before['entries'],_deadline=deadline);byrel={e['path']:e for e in iter_deadline(expected_entries,deadline)};outputs=[]
 for d in iter_deadline(plan['inputs']['documents'],deadline):
  if d['root_id'] not in mapping:raise SafeError('binding-mismatch')
  rel=mapping[d['root_id']]+'/'+d['relative_path'];source=staging.source/rel
  if _metadata(source,b['max_document_bytes'],deadline=staging.deadline)!={'bytes':d['bytes'],'sha256':d['sha256']} or read_json(source,max_bytes=b['max_document_bytes'],_deadline=deadline)!=d['content']:raise SafeError('binding-mismatch')
 for p in iter_deadline(profile['protected_entries'],deadline):
  source=staging.source/mapping[p['root_id']]/p['relative_path']
  if _metadata(source,b['max_output_bytes'],deadline=staging.deadline)['sha256']!=p['sha256']:raise SafeError('binding-mismatch')
 tree=OwnedTree(staging.sandbox,prefix='.trasporto-relocation-',deadline=deadline);published=False
 try:
  _copy_snapshot(staging.source,tree,staging.before,b,staging.deadline)
  for d in iter_deadline(plan['inputs']['documents'],deadline):
   staging.tick('before-document-cas',tree.root);value=json_copy(d['content'],_deadline=deadline)
   for change in iter_deadline(plan['changes'],deadline):
    if change['document_id']==d['document_id']:
     parent,key,_=_pointer(value,change['pointer'],deadline=deadline);parent[key]=change['after_value']
   data=canonical(value,_deadline=deadline)+b'\n'
   if len(data)>b['max_document_bytes']:raise SafeError('budget-exceeded')
   rel=mapping[d['root_id']]+'/'+d['relative_path'];target=tree.root/rel;original=tree.entries[target];replacement=tree.write('document-replacement',data)
   if tree.identity(target)!=original:raise SafeError('source-drift')
   os.chmod(replacement,byrel[rel]['mode']);_deadline_check(deadline);os.replace(replacement,target);_deadline_check(deadline);tree.entries.pop(replacement);tree.entries.pop(target);tree.register(target);quarantine._directory_sync(target.parent,deadline=deadline);_deadline_check(deadline)
   meta=_metadata(target,b['max_document_bytes'],deadline=staging.deadline);byrel[rel].update(meta);outputs.append({'document_id':d['document_id'],'file':{'logical_root':d['root_id'],'relative_path':d['relative_path'],**meta,'mode':byrel[rel]['mode']}});staging.tick('after-document-cas',tree.root)
  actual=_tree_snapshot(tree.root,b,staging.deadline)
  if actual['entries']!=expected_entries:raise SafeError('verification-failed')
  tree.assert_exact();staging.tick('before-publication',tree.root);quarantine._directory_sync(tree.root,deadline=deadline);_deadline_check(deadline);_publish(tree.root,staging.output);published=True;_deadline_check(deadline);quarantine._directory_sync(staging.output.parent,deadline=deadline);_deadline_check(deadline);staging.tick('after-publication',staging.output)
  if _tree_snapshot(staging.output,b,staging.deadline)['entries']!=expected_entries:raise SafeError('verification-failed')
  receipt={'schema':'trasporto-relocation-receipt-v1','binding_refs':profile['binding_refs'],'plan_digest':digest(plan,_deadline=deadline),'input_digests':plan['input_digests'],'document_outputs':outputs,'protected_entries_digest':digest(profile['protected_entries'],_deadline=deadline),'findings':plan['findings'],'actual_staging_identity_digest':physical_identity(staging.output),'activation':False,'activation_allowed':False,'writers_started':[]};validate('RelocationReceipt',receipt,_deadline=deadline);staging.tick('before-relocation-receipt',staging.output);return receipt
 except BaseException as exc:
  if published:raise SafeError('publication-unknown') from None
  try:tree.cleanup(deadline=staging.deadline)
  except BaseException:raise SafeError('cleanup-unknown') from None
  if isinstance(exc,SafeError):raise
  raise SafeError('relocation-refused') from None


def _native_remaining(context):
 from .restore import _native_budgets
 remaining=int(context.deadline-time.monotonic())
 if remaining<1:raise SafeError('budget-exceeded')
 native=_native_budgets(context.plan['inputs']['policy']['budgets'],deadline=context.deadline);b=context.budgets
 for key,small in iter_deadline([('max_entries','max_items'),('max_depth','max_depth'),('max_artifact_bytes','max_output_bytes'),('max_memory_bytes','max_memory_bytes'),('max_scratch_bytes','max_scratch_bytes'),('max_command_bytes','max_log_bytes')],context.deadline):native[key]=min(native[key],b[small])
 native['deadline_seconds']=min(remaining,native['deadline_seconds'],b['command_seconds']);return native


def _verify_original_restore(context):
 from .transport import _metadata
 from . import capture_backends,quarantine
 from .git_restore import GitBackend,verify_git_publication
 manifest=context.plan['inputs']['manifest'];entries={}
 for layer in iter_deadline(manifest['layers'],context.deadline):
  for e in iter_deadline(layer['document']['entries'],context.deadline):entries[(e['key']['root_id'],e['key']['path'])]=e
 mapping={m['root_id']:m['staging_relative'] for m in iter_deadline(context.plan['inputs']['policy']['root_map'],context.deadline)}
 for root in iter_deadline(manifest['source_supplement']['document']['root_metadata'],context.deadline):
  if stat.S_IMODE((context.source/mapping[root['root_id']]).stat().st_mode)!=root['mode']:raise SafeError('verification-failed')
 dbs={d['database_id']:d for d in iter_deadline(context.plan['inputs']['inventory']['databases'],context.deadline)};expected={d['database_id']:d['readback'] for d in iter_deadline(context.result['native_readbacks'],context.deadline)}
 if set(dbs)!=set(expected):raise SafeError('coverage-conflict')
 for (rid,rel),e in iter_deadline(entries.items(),context.deadline):
  path=context.source/mapping[rid]/rel;remaining=_native_remaining(context)
  try:s=path.lstat()
  except OSError:raise SafeError('verification-failed') from None
  if stat.S_IMODE(s.st_mode)!=e['mode']:raise SafeError('verification-failed')
  if e['database_id'] is not None:
   db=dbs[e['database_id']]
   actual=quarantine.describe(path,budgets=remaining,deadline=context.deadline)['readback'] if db['database_type']=='quarantine-schema2' else capture_backends.readback_database(path,db,budgets=remaining,scratch_root=context.sandbox,deadline=context.deadline)
   if db['database_type']=='quarantine-schema2' and context.plan['inputs']['policy']['projection']=='clear-cache-v1':
    audit=read_json(context.source/'_audit'/('native-'+e['database_id']+'.json'),_deadline=context.deadline);layers.validate('NativeRestoreAudit',audit,_deadline=context.deadline)
    raw=quarantine.describe(context.source/'_audit'/(e['database_id']+'-raw.sqlite'),budgets=_native_remaining(context),deadline=context.deadline)['readback'];a={t['name']:t for t in iter_deadline(raw['tables'],context.deadline)};z={t['name']:t for t in iter_deadline(actual['tables'],context.deadline)}
    if audit['binding']!=context.plan['binding'] or audit['restore_plan_digest']!=digest(context.plan,_deadline=context.deadline) or audit['database_id']!=e['database_id'] or audit['raw_readback']!=expected[e['database_id']] or raw!=expected[e['database_id']] or audit['materialized_readback']!=actual or raw['schema_digest']!=actual['schema_digest'] or a['quarantined_databases']!=z['quarantined_databases'] or z['agent_integrity_verifications']['rows']!=0:raise SafeError('verification-failed')
   elif actual!=expected[e['database_id']]:raise SafeError('verification-failed')
  elif e['kind']=='file':
   if _metadata(path,remaining['max_artifact_bytes'],deadline=context.deadline)!={'bytes':e['bytes'],'sha256':e['sha256']}:raise SafeError('verification-failed')
  elif e['kind']=='directory':
   if not stat.S_ISDIR(s.st_mode):raise SafeError('verification-failed')
  elif not stat.S_ISLNK(s.st_mode) or os.readlink(path)!=e['link_target']:raise SafeError('verification-failed')
 specs=manifest['git_specs']
 if specs:
  if type(context.git) is not GitBackend:raise SafeError('capability-unaccepted')
  context.git.deadline=context.deadline;cap=_native_remaining(context);context.git.budgets={k:min(v,cap[k]) for k,v in iter_deadline(context.git.budgets.items(),context.deadline)};context.git.timeout=min(context.git.timeout,context.budgets['command_seconds'],context.git.budgets['deadline_seconds']);verify_git_publication(specs,destination=context.source,backend=context.git)
