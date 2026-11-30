"""Fixture-only multiroot transactions; no live publication authority or engine."""
import copy,time,hashlib,datetime
from pathlib import Path
from .relocation import validate,_unique,_work_bound,_complete_keys,_deadline_check,_operation_deadline,_budget_record
from .integrity import SafeError,digest,json_copy,bytes_digest,iter_deadline,safe_path,overlaps,canonical,relative
from . import restore,layers,capture

def compute_materialization_space(records,*,deadline=None):
 """Independent filesystems; accepted S05 peak and deployment floor never offset."""
 _unique(records,lambda x:x.get('filesystem_identity_digest') if type(x) is dict else None,deadline=deadline);result=[]
 for row in iter_deadline(records,deadline):
  validate('Coexistence',row,_deadline=deadline)
  if row['copy_mode']=='rename-only' and row['final_copy']!=0:raise SafeError('budget-exceeded')
  peak=sum(row[k] for k in iter_deadline(('accepted_s05_peak','relocation','retained_unique','final_copy','verify_scratch','metadata','reserve'),deadline));required=max(peak,row['accepted_floor'])
  if required>=2**63 or row['observed_free_bytes']<required:raise SafeError('budget-exceeded')
  result.append({'filesystem_identity_digest':row['filesystem_identity_digest'],'peak_bytes':peak,'required_free_bytes':required,'observed_free_bytes':row['observed_free_bytes']})
 if not result:raise SafeError('budget-exceeded')
 return sorted(result,key=lambda x:x['filesystem_identity_digest'])

def _raw_restore(restored,policy,deadline=None,capture_policy=None,protected_roots=()):
 _deadline_check(deadline)
 validate('Restored',restored,_deadline=deadline,_guard_in_worker=deadline is not None);docs=restored['restore_documents'];p=docs['plan'];r=docs['result'];refs=policy['binding_refs'];restore.verify_restore_plan(p,trusted_digest=digest(p,_deadline=deadline),_deadline=deadline,_supervisor_budgets=policy['budgets'],_guard_inputs=restored['expected_guard'],_capture_policy=capture_policy,_protected_roots=protected_roots);_deadline_check(deadline);manifest=p['inputs']['manifest'];receipt=r['receipt']
 selected=[digest(v,_deadline=deadline) for v in iter_deadline((p,r,docs['coverage'],docs['files']),deadline)]
 for d in iter_deadline(restored['projection_proof_refs'],deadline):
  data=canonical(d['document'],_deadline=deadline)+b'\n'
  if (len(data),bytes_digest(data,_deadline=deadline))!=(d['file']['bytes'],d['file']['sha256']):raise SafeError('binding-mismatch')
 if len(set(policy['accepted_restore_digests']))!=4 or set(selected)!=set(policy['accepted_restore_digests']):raise SafeError('binding-mismatch')
 if p['binding']!=refs['binding'] or p['blockers'] or receipt['binding']!=refs['binding'] or receipt['restore_plan_digest']!=digest(p,_deadline=deadline) or receipt['capture_set_sha256']!=refs['capture_set_digest'] or r['committed'] or receipt['readback']['blockers'] or not _complete_keys(receipt['readback'],deadline=deadline):raise SafeError('binding-mismatch')
 expected=[manifest[k] for k in iter_deadline(('capture_set','source_supplement','native_generation','coverage'),deadline)]+manifest['layers']+manifest['native_verifications']
 if docs['coverage']!=manifest['coverage']['document'] or sorted(digest(v,_deadline=deadline) for v in iter_deadline(docs['files'],deadline))!=sorted(digest(v,_deadline=deadline) for v in iter_deadline(expected,deadline)) or len(_unique(docs['files'],lambda d:d['file']['path'],deadline=deadline))!=len(expected):raise SafeError('coverage-conflict')
 entries=[e for layer in iter_deadline(manifest['layers'],deadline) for e in iter_deadline(layer['document']['entries'],deadline)]
 if restored['content_manifest']!=entries or [x['file'] for x in iter_deadline(restored['projection_proof_refs'],deadline)]!=receipt['projection_receipts']:raise SafeError('coverage-conflict')
 _unique(restored['trusted_restore_file_hashes'],lambda f:f['path'],deadline=deadline)
 for key,accepted in iter_deadline([('relocation_receipt','accepted_relocation_digest'),('environment_comparison','accepted_environment_digest')],deadline):
  if restored[key]['binding_refs']!=refs or digest(restored[key],_deadline=deadline)!=policy[accepted]:raise SafeError('binding-mismatch')
 env=restored['environment_comparison']
 if not env['compatible'] or env['blockers'] or any(f['required'] and f['status']=='open' for f in iter_deadline(env['findings'],deadline)):raise SafeError('environment-blocked')
 if restored['relocation_receipt']['findings'] or digest(restored['expected_guard'],_deadline=deadline)!=policy['guard_subject_digest']:raise SafeError('binding-mismatch')
 return p

def _validate_tree_entries(entries,b,deadline=None):
 _deadline_check(deadline)
 import unicodedata
 bypath=_unique(entries,lambda e:e['path'],deadline=deadline);aliases=set()
 if not entries or entries[0]['path']!='' or entries[0]['kind']!='directory':raise SafeError('invalid-schema')
 for e in iter_deadline(entries,deadline):
  validate('TreeEntry',e,_deadline=deadline);path=e['path']
  if path:
   relative(path)
   if len(path.split('/'))>b['max_depth'] or str(Path(path).parent)!='.' and bypath.get(str(Path(path).parent),{}).get('kind')!='directory':raise SafeError('path-unsafe')
  alias=unicodedata.normalize('NFC',path).casefold()
  if alias in aliases:raise SafeError('path-unsafe')
  aliases.add(alias)
  if e['kind']=='directory' and (e['bytes']!=0 or e['sha256'] is not None or e['link_target'] is not None) or e['kind']=='file' and (e['sha256'] is None or e['link_target'] is not None) or e['kind']=='symlink' and (e['link_target'] is None or '\x00' in e['link_target'] or e['bytes']!=len(e['link_target'].encode()) or e['sha256']!=bytes_digest(e['link_target'].encode(),_deadline=deadline)):raise SafeError('invalid-schema')
 if len(entries)>b['max_items'] or sum(e['bytes'] for e in iter_deadline(entries,deadline))>b['max_output_bytes']:raise SafeError('budget-exceeded')


def plan_materialization(restored,final_roots,*,inventory,policy):
 started=time.monotonic()
 try:budget=_budget_record(policy,'budgets');raw_budget=_budget_record(restored,'restore_documents','plan','inputs','policy','budgets')
 except (KeyError,TypeError):raise SafeError('invalid-schema') from None
 deadline=_operation_deadline(started,(budget,'total_seconds'),(raw_budget,'total_seconds'))
 return _plan_materialization(restored,final_roots,inventory=inventory,policy=policy,deadline=deadline)

def _plan_materialization(restored,final_roots,*,inventory,policy,deadline=None,capture_policy=None):
 _deadline_check(deadline)
 from .inventory import physical_identity
 raw={'restored':restored,'final_roots':final_roots,'inventory':inventory,'policy':policy};validate('MaterializationInputs',raw,_deadline=deadline);validate('BindingRefs',policy['binding_refs'],_deadline=deadline);_work_bound(raw,policy['budgets'],deadline);p=_raw_restore(restored,policy,deadline,capture_policy,[r[k]['path'] for r in iter_deadline(final_roots,deadline) for k in iter_deadline(('source_staging_root','final_root','quarantine_root'),deadline) if r[k] is not None])
 if digest(final_roots,_deadline=deadline)!=policy['final_roots_digest'] or digest(inventory,_deadline=deadline)!=policy['inventory_digest']:raise SafeError('binding-mismatch')
 roots=_unique(final_roots,lambda r:r['root_id'],deadline=deadline);old=_unique(inventory,lambda r:r['root_id'],deadline=deadline);mapping=_unique(p['inputs']['policy']['root_map'],lambda r:r['root_id'],deadline=deadline)
 if set(roots)!=set(mapping) or set(old)-set(roots):raise SafeError('coverage-conflict')
 paths=[];fs=set();scopes=[];retain=[];actions=[]
 def action(kind,rid):actions.append({'sequence':len(actions),'kind':kind,'root_id':rid})
 for rid,row in iter_deadline(roots.items(),deadline):
  _deadline_check(deadline)
  for label in iter_deadline(('source_staging_root','final_root','quarantine_root'),deadline):
   _deadline_check(deadline)
   root=row[label]
   if root is None:continue
   path=safe_path(root['path'],_deadline=deadline)
   if root['root_id']!=rid or root['host_identity_digest']!=policy['binding_refs']['binding']['target_identity_digest'] or path==path.parent or any(overlaps(path,x,_deadline=deadline) for x in iter_deadline(paths,deadline)) or any(overlaps(path,x,_deadline=deadline) for x in iter_deadline(policy['forbidden_roots'],deadline)):raise SafeError('path-unsafe')
   paths.append(path)
   if physical_identity(path.parent)!=root['parent_identity_digest'] or digest({'device':path.parent.stat().st_dev},_deadline=deadline)!=root['filesystem_id']:raise SafeError('binding-mismatch')
   fs.add(root['filesystem_id'])
  if row['source_staging_root']['expected_identity_digest']!=row['expected_staging_identity_digest'] or row['final_root']['expected_identity_digest']!=row['expected_old_identity_digest']:raise SafeError('binding-mismatch')
  action('prepare',rid)
  if rid in old:
   inv=old[rid];_validate_tree_entries(inv['entries'],policy['budgets'],deadline);_validate_tree_entries(inv['retain_entries'],policy['budgets'],deadline)
   if not inv['entries'] or inv['entries']!=inv['retain_entries'] or row['quarantine_root'] is None or row['expected_old_identity_digest'] is None or row['old_inventory_digest']!=digest(inv['entries'],_deadline=deadline) or row['retain_entries_digest']!=digest(inv['retain_entries'],_deadline=deadline) or row['quarantine_root']['expected_identity_digest'] is not None:raise SafeError('binding-mismatch')
   scopes.append({'root_id':rid,'quarantine_path':row['quarantine_root']['path']});retain.append({'root_id':rid,'entries':inv['retain_entries']});action('quarantine',rid)
  elif any(row[k] is not None for k in iter_deadline(('quarantine_root','old_inventory_digest','retain_entries_digest','expected_old_identity_digest'),deadline)):raise SafeError('binding-mismatch')
  action('publish',rid);action('verify',rid)
 if digest(scopes,_deadline=deadline)!=policy['quarantine_scope_digest'] or digest(retain,_deadline=deadline)!=policy['retained_unique_data_digest']:raise SafeError('binding-mismatch')
 records=_unique(policy['per_filesystem_peak'],lambda r:r['filesystem_identity_digest'],deadline=deadline);oldpolicy=p['inputs']['policy'];baseline=restore.compute_peak_space(oldpolicy['space_stages'],deployment_lower_bound_bytes=oldpolicy['deployment_lower_bound_bytes'],_deadline=deadline);baseline={x['filesystem_identity_digest']:x for x in iter_deadline(baseline['per_filesystem'],deadline)}
 if set(records)!=fs or set(baseline)-fs or policy['deployment_floor_policy_digest']!=oldpolicy['deployment_floor_policy_digest']:raise SafeError('binding-mismatch')
 content_bytes=sum(e['bytes'] for e in iter_deadline(restored['content_manifest'],deadline) if e['kind']=='file')+sum(d['file']['bytes'] for d in iter_deadline(restored['relocation_receipt']['document_outputs'],deadline));total_retained=sum(e['bytes'] for x in iter_deadline(inventory,deadline) for e in iter_deadline(x['retain_entries'],deadline))
 for disk,r in iter_deadline(records.items(),deadline):
  _deadline_check(deadline)
  accepted=baseline.get(disk)
  if r['accepted_floor']<oldpolicy['deployment_lower_bound_bytes'] or accepted and r['accepted_s05_peak']<accepted['peak_bytes'] or r['relocation']<content_bytes or r['verify_scratch']<min(policy['budgets']['max_scratch_bytes'],oldpolicy['budgets']['max_scratch_bytes']) or r['metadata']<len(canonical(raw,_deadline=deadline))+len(roots)*4096:raise SafeError('budget-exceeded')
  if r['copy_mode']=='verified-copy' and r['final_copy']<content_bytes or r['retained_unique']<total_retained:raise SafeError('budget-exceeded')
 actions=[]
 for rid in iter_deadline(roots,deadline):action('prepare',rid)
 for rid,row in iter_deadline(roots.items(),deadline):
  _deadline_check(deadline)
  if row['quarantine_root'] is not None:action('quarantine',rid)
  action('publish',rid)
 for rid in iter_deadline(roots,deadline):action('verify',rid)
 space=compute_materialization_space(policy['per_filesystem_peak'],deadline=deadline);out={'schema':'trasporto-materialization-plan-v1','inputs':json_copy(raw,_deadline=deadline),'input_digests':{k:digest(v,_deadline=deadline) for k,v in iter_deadline(raw.items(),deadline)},'root_publications':json_copy(final_roots,_deadline=deadline),'actions':actions,'space':space,'blockers':[]};validate('MaterializationPlan',out,_deadline=deadline);return out



class FixtureBackend:
 """Fixed temporary fixture capability. Constructor selections are not JSON."""
 def __init__(self,*,sandbox,journal_root,capture_context,capture_policy,restore_plan,restore_result,trusted_files,relocation_plan,relocation_receipt,environment_source,environment_policy,environment_probe,guard_inputs,guard_reader,target_identity_reader,writer_requirements,writer_observer,selected_writer_digest,publication_grant,selected_floor,git_backend=None,quarantine_backend=None,fault=None,external_target_observations=()):
  import os,tempfile
  from .integrity import contains
  from .inventory import physical_identity
  from . import relocation,environment,operator,evidence as ev
  self.sandbox=safe_path(sandbox);self.journal_root=safe_path(journal_root)
  if not contains(safe_path(Path(tempfile.gettempdir()).resolve()),self.sandbox,strict=True) or not self.sandbox.is_dir() or self.sandbox.stat().st_uid!=os.getuid() or self.sandbox.stat().st_mode&0o077 or self.journal_root.parent!=self.sandbox:raise SafeError('path-unsafe')
  if type(capture_context) is not capture.CaptureExecutionContext or type(environment_probe) is not environment.EnvironmentProbe or not callable(guard_reader) or not callable(target_identity_reader) or not callable(writer_observer):raise SafeError('capability-unaccepted')
  capture.validate('Policy',capture_policy);restore.verify_restore_plan(restore_plan,trusted_digest=digest(restore_plan));layers.validate('Result',restore_result);validate('RelocationReceipt',relocation_receipt);validate('FixturePublicationGrant',publication_grant);operator._inputs(guard_inputs);ev.check_requirements(writer_requirements)
  if relocation.plan_relocation(**{k:relocation_plan['inputs'][k] for k in ('documents','rules')},machine_profile=relocation_plan['inputs']['machine_profile'])!=relocation_plan or relocation_receipt['plan_digest']!=digest(relocation_plan) or relocation_receipt['input_digests']!=relocation_plan['input_digests']:raise SafeError('binding-mismatch')
  if restore_plan['binding']!=capture_context.binding or capture_policy['binding']!=capture_context.binding or digest(capture_policy)!=restore_plan['inputs']['manifest']['capture_set']['document']['provider_policy_digest']:raise SafeError('binding-mismatch')
  if type(external_target_observations) not in (list,tuple) or len(external_target_observations)>10000:raise SafeError('invalid-schema')
  for row in external_target_observations:validate('SelectedExternalTarget',row)
  self.external_targets=copy.deepcopy(list(external_target_observations));self.external_work_bytes=0;self.external_work_items=0
  self.cached_comparison=None;self.environment_window=None
  self.capture=capture_context;self.capture_policy=copy.deepcopy(capture_policy);self.plan=copy.deepcopy(restore_plan);self.result=copy.deepcopy(restore_result);self.trusted_files=copy.deepcopy(trusted_files);self.relocation_plan=copy.deepcopy(relocation_plan);self.relocation=copy.deepcopy(relocation_receipt);self.env_source=copy.deepcopy(environment_source);self.env_policy=copy.deepcopy(environment_policy);self.env_probe=environment_probe;self.guard=copy.deepcopy(guard_inputs);self.guard_reader=guard_reader;self.target_identity_reader=target_identity_reader;self.requirements=copy.deepcopy(writer_requirements);self.writer=writer_observer;self.writer_digest=selected_writer_digest;self.grant=copy.deepcopy(publication_grant);self.floor=copy.deepcopy(selected_floor);self.git=git_backend;self.quarantine=quarantine_backend;self.fault=fault;self.parent_identity=physical_identity(self.sandbox);self.deadline=None;self.budgets=None;self.calls=[];self.namespace={};self.journal=[];self.proofs=[];self.scratch_bytes=0;self.metadata_bytes=0;self.material_plan=None;self.supplied_evidence=None;self.active_root=None
 def remaining_budgets(self):
  from .relocation import _native_remaining
  b=_native_remaining(self);b['max_scratch_bytes']=min(b['max_scratch_bytes'],self.budgets['max_scratch_bytes']-self.scratch_bytes-self.metadata_bytes)
  if b['max_scratch_bytes']<1:raise SafeError('budget-exceeded')
  return b
 def _current(self,_pair=None):
  import shutil
  from . import evidence as ev,operator,environment
  from .inventory import physical_identity
  if self.deadline is None or time.monotonic()>=self.deadline or physical_identity(self.sandbox)!=self.parent_identity:raise SafeError('budget-exceeded')
  supervisor_budget=json_copy(self.budgets,_deadline=self.deadline);supervisor_budget['max_scratch_bytes']-=self.scratch_bytes+self.metadata_bytes
  if supervisor_budget['max_scratch_bytes']<1:raise SafeError('budget-exceeded')
  refs=self.material_plan['inputs']['policy']['binding_refs'];layers.check_packet(refs['binding'],deadline=self.deadline);policy=self.material_plan['inputs']['policy']
  from .s06_validation import _CurrentSnapshot
  environment_followup=self.env_probe.capture is self.capture and self.env_probe.capture_policy==self.capture_policy
  with _CurrentSnapshot.open(self.capture,refs['binding'],'materialization-current',self.capture_policy,deadline=self.deadline,budgets=supervisor_budget,restore_budget=self.plan['inputs']['policy']['budgets'],materialization=True,environment_followup=environment_followup,pair=_pair,protected_roots=[r[k]['path'] for r in iter_deadline(self.material_plan['root_publications'],self.deadline) for k in iter_deadline(('source_staging_root','final_root','quarantine_root'),self.deadline) if r[k] is not None]) as current_proof:
   clock_value=self.capture.clock();_deadline_check(self.deadline);now=ev.timestamp(clock_value)
   if now>=ev.timestamp(policy['expires_at']) or not ev.timestamp(self.grant['issued_at'])<=now<ev.timestamp(self.grant['expires_at']):raise SafeError('binding-mismatch')
   current_proof.await_guard();observed=self.guard_reader();_deadline_check(self.deadline);current_proof.guard(observed)
   if {t['id'] for t in iter_deadline(observed['tools'],self.deadline)}!={'guard','node','app','python'} or observed!=self.guard or observed!=self.material_plan['inputs']['restored']['expected_guard']:raise SafeError('binding-mismatch')
   current_proof.await_identity();actual_identity=self.target_identity_reader();_deadline_check(self.deadline);current_proof.identity_observation(actual_identity)
   if actual_identity!=observed['identity']:raise SafeError('binding-mismatch')
   selected=self.relocation_plan['inputs']['machine_profile']['wrapper_selection'];tools={t['id']:t for t in iter_deadline(observed['tools'],self.deadline)};argv=observed['launch_request']['argv']
   if observed['service']['working_directory']!=selected['target_home'] or observed['service']['program_arguments']!=[tools['guard']['path'],*argv] or argv[:2]!=[selected['target_node'],selected['target_entry']] or tools['node']['path']!=selected['target_node'] or tools['app']['path']!=selected['target_entry']:raise SafeError('binding-mismatch')
   from .transport import _metadata
   for tool in iter_deadline(tools.values(),self.deadline):
    if _metadata(safe_path(tool['path'],_deadline=self.deadline),self.budgets['max_output_bytes'],deadline=self.deadline)['sha256']!=tool['sha256']:raise SafeError('source-drift')
   current=self.capture.current_reader();_deadline_check(self.deadline);cp=current['checkpoint'];op=current['registry']['events'][-1]['state']['operation'];launch=observed['launch_request'];wb=self.supplied_evidence['zero_writer_evidence'];bound=wb['binding']
   if launch['gate']['phase']!=current['registry']['events'][-1]['state']['phase']:raise SafeError('binding-mismatch')
   if cp!=self.supplied_evidence['current_checkpoint'] or observed['expected_checkpoint']!=cp or digest(cp,_deadline=self.deadline)!=refs['checkpoint_digest'] or (launch['operation'],launch['host'],launch['generation'],launch['plan_digest'],launch['gate']['epoch'])!=(op['id'],op['target'],op['target_generation'],op['plan_digest'],cp['epoch']):raise SafeError('binding-mismatch')
   if observed['identity']['identity_digest']!=op['host_identity_digest'] or refs['binding']['target_identity_digest']!=op['host_identity_digest'] or (launch['host_identity_digest'],launch['executable'],launch['executable_digest'],launch['command_kind'],digest(launch['argv'],_deadline=self.deadline))!=(op['host_identity_digest'],op['executable'],op['executable_digest'],op['command_kind'],op['argv_digest']):raise SafeError('binding-mismatch')
   if (refs['binding']['operation_id'],refs['binding']['approved_plan_digest'],refs['binding']['epoch'])!=(op['id'],op['plan_digest'],cp['epoch']):raise SafeError('binding-mismatch')
   if (bound['operation'],bound['source'],bound['target'],bound['target_generation'],bound['source_identity_digest'],bound['host_identity_digest'],bound['epoch'],bound['plan_digest'],bound['registry_id'])!=(op['id'],op['source'],op['target'],op['target_generation'],op['source_identity_digest'],op['host_identity_digest'],cp['epoch'],op['plan_digest'],cp['registry_id']):raise SafeError('binding-mismatch')
   state=current['registry']['events'][-1]['state'];roles={h['id']:h['role'] for h in iter_deadline(state['hosts'],self.deadline)}
   if state['phase']!='FREEZING' or state['active_host']!=op['source'] or state['active_generation']!=op['parent_generation'] or roles.get(op['source'])!='ACTIVE_WRITER' or roles.get(op['target'])!='RECOVERY_TARGET':raise SafeError('binding-mismatch')
   current_proof.await_writers();raw=self.writer();_deadline_check(self.deadline);validate('WriterObservation',raw,_deadline=self.deadline)
   if wb['requirements']!=self.requirements or digest(raw,_deadline=self.deadline)!=self.writer_digest or raw['binding']!=bound or set(raw['source_classes'])!=set(self.requirements['writer_classes']) or set(raw['target_classes'])!=set(self.requirements['writer_classes']) or any(type(n) is not int or not 0<=n<=1000000 for n in iter_deadline(raw['source_classes'].values(),self.deadline)) or any(type(n) is not int or n!=0 for n in iter_deadline(raw['target_classes'].values(),self.deadline)) or not ev.timestamp(raw['observed_at'])<=now<ev.timestamp(raw['expires_at']):raise SafeError('writer-observation-refused')
   current_proof.writers({'records':wb['records'],'requirements':self.requirements,'binding':bound,'now':now.isoformat()});rules={r['kind'] for r in iter_deadline(self.requirements['rules'],self.deadline)}
   if set(rules)!={'target-writers'}:raise SafeError('writer-observation-refused')
   if any(r['kind']!='target-writers' or r['raw_result_digest']!=digest(raw,_deadline=self.deadline) or r['result']['writer_count']!=0 or r['result']['classes']!=raw['target_classes'] for r in iter_deadline(wb['records'],self.deadline)):raise SafeError('writer-observation-refused')
   join=self.supplied_evidence['target_proof_inputs']['generation_join']
   if join!={'capture_generation_id':refs['binding']['generation_id'],'authority_target_generation':op['target_generation'],'capture_set_sha256':refs['capture_set_digest']}:raise SafeError('binding-mismatch')
   # Supplied staging proof is never authority for a different actual root.
   if any(self.supplied_evidence['target_proof_inputs'][k] for k in iter_deadline(('projections','verifications','proofs'),self.deadline)):raise SafeError('target-proof-required')
   for row in iter_deadline(self.material_plan['space'],self.deadline):
    fs=row['filesystem_identity_digest'];paths=[r[label]['path'] for r in iter_deadline(self.material_plan['root_publications'],self.deadline) for label in iter_deadline(('source_staging_root','final_root','quarantine_root'),self.deadline) if r[label] is not None and r[label]['filesystem_id']==fs]
    if fs not in self.floor or self.material_plan['inputs']['policy']['per_filesystem_peak'][next(i for i,x in iter_deadline(enumerate(self.material_plan['inputs']['policy']['per_filesystem_peak']),self.deadline) if x['filesystem_identity_digest']==fs)]['accepted_floor']<self.floor[fs] or not paths or min(shutil.disk_usage(safe_path(p,_deadline=self.deadline).parent).free for p in iter_deadline(paths,self.deadline))<max(row['required_free_bytes'],self.floor[fs]):raise SafeError('budget-exceeded')
   self.capture.namespace_guard(self.sandbox,None,'materialization-namespace')
   for path,expected in iter_deadline(self.namespace.items(),self.deadline):
    p=safe_path(path,_deadline=self.deadline)
    try:actual=physical_identity(p)
    except (OSError,SafeError):actual=None
    if actual!=expected:raise SafeError('source-drift')
   if environment_followup:target=self.env_probe.read(self.env_source['selection'],refs,self.deadline,budgets=supervisor_budget,_current_proof=current_proof)
  if not environment_followup:target=self.env_probe.read(self.env_source['selection'],refs,self.deadline,budgets=supervisor_budget)
  if self.cached_comparison is None:
   self.cached_comparison=environment._compare_environment(self.env_source,target,policy=self.env_policy,deadline=self.deadline);observations=[self.env_source,target,*self.env_policy['evidence_inputs']];self.environment_window=(max(ev.timestamp(x['observed_at']) for x in iter_deadline(observations,self.deadline)),min(min(ev.timestamp(x['expires_at']),ev.timestamp(x['observed_at'])+datetime.timedelta(seconds=self.env_policy['budgets']['freshness_seconds'])) for x in iter_deadline(observations,self.deadline)))
  if self.supplied_evidence['environment_evidence']!=[target] or digest(target,_deadline=self.deadline)!=self.env_policy['target_lock_digest'] or digest(self.env_source,_deadline=self.deadline)!=self.env_policy['source_lock_digest'] or not self.environment_window[0]<=now<self.environment_window[1] or self.cached_comparison!=self.material_plan['inputs']['restored']['environment_comparison']:raise SafeError('environment-blocked')
  if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
 def tick(self,phase,root=None):
  from .s06_validation import _CurrentPair
  if self.env_probe.capture is self.capture and self.env_probe.capture_policy==self.capture_policy:
   with _CurrentPair(phase,self.capture.binding,self.deadline) as pair:
    self._current(_pair=pair);self.calls.append(phase)
    if self.fault:self.fault(root,phase)
    self._current(_pair=pair)
  else:
   self._current();self.calls.append(phase)
   if self.fault:self.fault(root,phase)
   self._current()
 def append(self,action,rid,status,before=None,after=None):
  import os
  from .integrity import canonical,exclusive_json
  from .quarantine import _directory_sync
  self.active_root=rid;self.tick('journal-'+status+'-open',self.journal_root)
  entry={'schema':'trasporto-materialization-journal-v1','transaction_id':'fixture-materialization','sequence':len(self.journal),'previous_entry_digest':digest(self.journal[-1],_deadline=self.deadline) if self.journal else None,'plan_digest':digest(self.material_plan,_deadline=self.deadline),'binding_refs':self.material_plan['inputs']['policy']['binding_refs'],'action':action,'root_id':rid,'expected_before':before,'observed_after':after,'status':status};validate('JournalEntry',entry,_deadline=self.deadline);size=len(canonical(entry,_deadline=self.deadline))+1
  if self.metadata_bytes+size>self.budgets['max_log_bytes'] or self.metadata_bytes+self.scratch_bytes+size>self.budgets['max_scratch_bytes']:raise SafeError('budget-exceeded')
  path=self.journal_root/(str(len(self.journal)).zfill(6)+'.json');exclusive_json(path,entry,_deadline=self.deadline);self.metadata_bytes+=size;self.tick('journal-'+status+'-file-fsync',self.journal_root);_directory_sync(self.journal_root,deadline=self.deadline);_deadline_check(self.deadline);self.tick('journal-'+status+'-dir-fsync',self.journal_root);self.journal.append(entry);return entry


def _selected_ingress(backend,plan):
 import hashlib,os
 from types import SimpleNamespace
 from .integrity import contains,read_json,canonical
 from .inventory import physical_identity
 from .transport import _metadata
 from .relocation import _tree_snapshot,_verify_original_restore,_pointer
 restored=plan['inputs']['restored'];b=backend.budgets
 if restored['restore_documents']['plan']!=backend.plan or restored['restore_documents']['result']!=backend.result or restored['trusted_restore_file_hashes']!=backend.trusted_files or restored['relocation_receipt']!=backend.relocation or restored['expected_guard']!=backend.guard:raise SafeError('binding-mismatch')
 original=safe_path(backend.plan['inputs']['policy']['output_root'],_deadline=backend.deadline);source=_tree_snapshot(original,b,backend.deadline);selected={};documents=[]
 for trust in iter_deadline(backend.trusted_files,backend.deadline):
  validate('FileTrust',trust,_deadline=backend.deadline);path=Path(trust['path'])
  if contains(original,path.parent,_deadline=backend.deadline):selected[str(path)]=trust['sha256']
  else:
   if _metadata(path,b['max_document_bytes'],deadline=backend.deadline)['sha256']!=trust['sha256']:raise SafeError('binding-mismatch')
   documents.append(read_json(path,max_bytes=b['max_document_bytes'],_deadline=backend.deadline))
 for d in iter_deadline(restored['projection_proof_refs'],backend.deadline):
  path=original/d['file']['path']
  if selected.get(str(path))!=d['file']['sha256'] or _metadata(path,b['max_document_bytes'],deadline=backend.deadline)!={k:d['file'][k] for k in iter_deadline(('bytes','sha256'),backend.deadline)} or read_json(path,max_bytes=b['max_document_bytes'],_deadline=backend.deadline)!=d['document']:raise SafeError('binding-mismatch')
 if sorted(digest(v,_deadline=backend.deadline) for v in iter_deadline(documents,backend.deadline))!=sorted(digest(v,_deadline=backend.deadline) for v in iter_deadline((backend.plan,backend.result),backend.deadline)) or {str(original/e['path']):e['sha256'] for e in iter_deadline(source['entries'],backend.deadline) if e['kind']!='directory'}!=selected:raise SafeError('binding-mismatch')
 check=SimpleNamespace(plan=backend.plan,result=backend.result,source=original,budgets=b,deadline=backend.deadline,sandbox=backend.sandbox,git=backend.git);_verify_original_restore(check)
 profile=backend.relocation_plan['inputs']['machine_profile'];derived=next(iter(plan['root_publications']))['source_staging_root']['path'];mapping={r['root_id']:r['staging_relative'] for r in iter_deadline(backend.plan['inputs']['policy']['root_map'],backend.deadline)};parents={safe_path(r['source_staging_root']['path'],_deadline=backend.deadline).parent for r in iter_deadline(plan['root_publications'],backend.deadline)}
 if len(parents)!=1:raise SafeError('binding-mismatch')
 base=parents.pop()
 if physical_identity(base)!=backend.relocation['actual_staging_identity_digest'] or profile['binding_refs']!=plan['inputs']['policy']['binding_refs'] or profile['final_roots']!=[r['final_root'] for r in iter_deadline(plan['root_publications'],backend.deadline)]:raise SafeError('binding-mismatch')
 expected=json_copy(source['entries'],_deadline=backend.deadline);byrel={e['path']:e for e in iter_deadline(expected,backend.deadline)};outputs={d['document_id']:d['file'] for d in iter_deadline(backend.relocation['document_outputs'],backend.deadline)}
 for d in iter_deadline(backend.relocation_plan['inputs']['documents'],backend.deadline):
  value=json_copy(d['content'],_deadline=backend.deadline)
  for change in iter_deadline(backend.relocation_plan['changes'],backend.deadline):
   if change['document_id']==d['document_id']:parent,key,_=_pointer(value,change['pointer'],deadline=backend.deadline);parent[key]=change['after_value']
  data=canonical(value,_deadline=backend.deadline)+b'\n';meta={'bytes':len(data),'sha256':bytes_digest(data,_deadline=backend.deadline)};rel=mapping[d['root_id']]+'/'+d['relative_path'];byrel[rel].update(meta)
  if outputs[d['document_id']]!={'logical_root':d['root_id'],'relative_path':d['relative_path'],**meta,'mode':byrel[rel]['mode']}:raise SafeError('binding-mismatch')
 actual=_tree_snapshot(base,b,backend.deadline)
 if actual['entries']!=expected:raise SafeError('verification-failed')
 from .integrity import contains
 if any(not contains(backend.sandbox,safe_path(r[k]['path'],_deadline=backend.deadline),strict=True,_deadline=backend.deadline) for r in iter_deadline(plan['root_publications'],backend.deadline) for k in iter_deadline(('source_staging_root','final_root','quarantine_root'),backend.deadline) if r[k] is not None):raise SafeError('path-unsafe')
 return original,source,base,actual


def materialize_runtime(plan,*,trusted_plan_digest,evidence,authorization,backend):
 started=time.monotonic()
 import os,fcntl,hashlib
 from .integrity import contains,canonical,exclusive_json
 from .inventory import physical_identity
 from .transport import OwnedTree
 from .relocation import _tree_snapshot,_copy_snapshot
 from .quarantine import _directory_sync
 from .archive import _publish
 if type(backend) is not FixtureBackend:raise SafeError('capability-unaccepted')
 deadline=started+min(backend.plan['inputs']['policy']['budgets']['total_seconds'],backend.capture_policy['budgets']['deadline_seconds']);_deadline_check(deadline)
 try:selected_budget=_budget_record(plan,'inputs','policy','budgets')
 except (KeyError,TypeError):raise SafeError('invalid-schema') from None
 deadline=_operation_deadline(started,(selected_budget,'total_seconds'),deadline=deadline);validate('Budget',selected_budget,_deadline=deadline)
 validate('MaterializationPlan',plan,_deadline=deadline);validate('MaterializationEvidence',evidence,_deadline=deadline);validate('FixturePublicationGrant',authorization,_deadline=deadline)
 if type(backend) is not FixtureBackend or digest(plan,_deadline=deadline)!=trusted_plan_digest or backend.material_plan is not None:raise SafeError('capability-unaccepted')
 raw=plan['inputs'];again=_plan_materialization(raw['restored'],raw['final_roots'],inventory=raw['inventory'],policy=raw['policy'],deadline=deadline,capture_policy=backend.capture_policy)
 if again!=plan or plan['blockers'] or authorization!=backend.grant:raise SafeError('binding-mismatch')
 refs=raw['policy']['binding_refs'];grant=authorization;scopes=[{'root_id':r['root_id'],'final_path':r['final_root']['path'],'quarantine_path':None if r['quarantine_root'] is None else r['quarantine_root']['path'],'actions':['publish'] if r['quarantine_root'] is None else ['publish','quarantine','retain']} for r in iter_deadline(plan['root_publications'],deadline)]
 from .evidence import timestamp
 clock_value=backend.capture.clock();_deadline_check(deadline);now=timestamp(clock_value)
 if evidence['binding_refs']!=refs or grant['binding_refs']!=refs or grant['plan_digest']!=digest(plan,_deadline=deadline) or grant['host_identity_digest']!=refs['binding']['target_identity_digest'] or grant['root_scopes']!=scopes or grant['retained_unique_data_digest']!=raw['policy']['retained_unique_data_digest'] or not timestamp(grant['issued_at'])<=now<timestamp(grant['expires_at']):raise SafeError('binding-mismatch')
 b=json_copy(raw['policy']['budgets'],_deadline=deadline);old=backend.plan['inputs']['policy']['budgets']
 for a,c in iter_deadline([('max_output_bytes','max_output_bytes'),('max_scratch_bytes','max_scratch_bytes'),('max_memory_bytes','max_memory_bytes'),('max_items','max_entries'),('max_depth','max_depth'),('total_seconds','total_seconds'),('command_seconds','command_seconds'),('max_log_bytes','max_command_stdout')],deadline):b[a]=min(b[a],old[c])
 backend.budgets=b;backend.deadline=deadline;backend.material_plan=json_copy(plan,_deadline=deadline);backend.supplied_evidence=json_copy(evidence,_deadline=deadline)
 for row in iter_deadline(plan['root_publications'],deadline):
  for label in iter_deadline(('source_staging_root','final_root','quarantine_root'),deadline):
   r=row[label]
   if r is not None:
    backend.namespace[r['path']]=r['expected_identity_digest'];backend.namespace[str(Path(r['path']).parent)]=r['parent_identity_digest']
 expected_observations=[{'root_id':r['root_id'],'path':r['final_root']['path'],'identity_digest':r['final_root']['expected_identity_digest'],'parent_identity_digest':r['final_root']['parent_identity_digest'],'filesystem_id':r['final_root']['filesystem_id'],'host_identity_digest':r['final_root']['host_identity_digest']} for r in iter_deadline(plan['root_publications'],deadline)]
 expected_free=[{'filesystem_identity_digest':r['filesystem_identity_digest'],'free_bytes':r['observed_free_bytes']} for r in iter_deadline(raw['policy']['per_filesystem_peak'],deadline)]
 actual_free=[{k:v for k,v in iter_deadline(x.items(),deadline) if k!='observed_at'} for x in iter_deadline(evidence['free_space_observations'],deadline)]
 if any(not now-datetime.timedelta(seconds=b['freshness_seconds'])<=timestamp(x['observed_at'])<=now for x in iter_deadline(evidence['free_space_observations'],deadline)):raise SafeError('binding-mismatch')
 if evidence['physical_root_observations']!=expected_observations or actual_free!=expected_free or set(evidence['selected_digests'])!={backend.writer_digest,digest(raw['restored'],_deadline=deadline),digest(evidence['environment_evidence'][0],_deadline=deadline)}:raise SafeError('binding-mismatch')
 backend.tick('before-ingress');_selected_external_targets(backend);original,original_snapshot,derived,derived_snapshot=_selected_ingress(backend,plan);backend.tick('after-ingress');_actual_links(backend,{r['root_id']:Path(r['source_staging_root']['path']) for r in iter_deadline(plan['root_publications'],deadline)})
 if backend.journal_root.exists():raise SafeError('resume-required')
 backend.journal_root.mkdir(mode=0o700);_directory_sync(backend.sandbox,deadline=deadline);_deadline_check(deadline);lockpath=backend.journal_root/'transaction.lock';lockfd=os.open(lockpath,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.fsync(lockfd);_deadline_check(deadline);_directory_sync(backend.journal_root,deadline=deadline);_deadline_check(deadline);fcntl.flock(lockfd,fcntl.LOCK_EX|fcntl.LOCK_NB);prepared={};snapshots={};published=False;root_verifications=[];oldinventory={r['root_id']:r for r in iter_deadline(raw['inventory'],deadline)}
 try:
  for row in iter_deadline(plan['root_publications'],deadline):
   rid=row['root_id'];backend.active_root=rid;source=safe_path(row['source_staging_root']['path'],_deadline=deadline);snap=_tree_snapshot(source,b,backend.deadline);snapshots[rid]=snap;before={'path':str(source),'identity_digest':physical_identity(source),'content_digest':digest(snap['entries'],_deadline=deadline)};backend.append('prepare',rid,'intent',before=before);backend.tick('copy-before',source);mode=next(x['copy_mode'] for x in iter_deadline(raw['policy']['per_filesystem_peak'],deadline) if x['filesystem_identity_digest']==row['final_root']['filesystem_id'])
   if mode=='rename-only':
    if row['source_staging_root']['filesystem_id']!=row['final_root']['filesystem_id']:raise SafeError('path-unsafe')
    tree=_RenameCandidate(source,snap,backend)
   else:
    tree=OwnedTree(Path(row['final_root']['path']).parent,prefix='.trasporto-materialization-',deadline=backend.deadline);_copy_snapshot(source,tree,snap,b,backend.deadline);backend.scratch_bytes+=snap['total_bytes']
   prepared[rid]=tree
   if backend.scratch_bytes+backend.metadata_bytes>b['max_scratch_bytes'] or sum(s['total_bytes'] for s in iter_deadline(snapshots.values(),deadline))>b['max_output_bytes']:raise SafeError('budget-exceeded')
   backend.tick('copy-after',tree.root);tree.assert_exact()
   if _tree_snapshot(tree.root,b,backend.deadline)['entries']!=snap['entries']:raise SafeError('verification-failed')
   backend.append('prepare',rid,'durable',before=before,after={'path':str(tree.root),'identity_digest':physical_identity(tree.root),'content_digest':digest(snap['entries'],_deadline=deadline)})
  # Any generated Git pointer adjustment happens only in the owned copies.
  _prepare_final_git(backend,prepared,snapshots)
  for row in iter_deadline(plan['root_publications'],deadline):
   rid=row['root_id'];backend.active_root=rid;tree=prepared[rid];final=safe_path(row['final_root']['path'],_deadline=deadline);snap=snapshots[rid]
   if row['quarantine_root'] is not None:
    old=safe_path(final,_deadline=deadline);old_snapshot=_tree_snapshot(old,b,backend.deadline)
    if old_snapshot['entries']!=oldinventory[rid]['entries']:raise SafeError('verification-failed')
    quarantine=safe_path(row['quarantine_root']['path'],_deadline=deadline);before={'path':str(old),'identity_digest':physical_identity(old),'content_digest':digest(old_snapshot['entries'],_deadline=deadline)};backend.append('quarantine',rid,'intent',before=before);backend.tick('quarantine-before',old);_publish(old,quarantine);published=True;_deadline_check(deadline);backend.namespace[str(old)]=None;backend.namespace[str(quarantine)]=physical_identity(quarantine);_directory_sync(old.parent,deadline=deadline);_deadline_check(deadline);_directory_sync(quarantine.parent,deadline=deadline);_deadline_check(deadline);backend.tick('quarantine-after',quarantine)
    if _tree_snapshot(quarantine,b,backend.deadline)['entries']!=old_snapshot['entries']:raise SafeError('verification-failed')
    backend.append('quarantine',rid,'durable',before=before,after={'path':str(quarantine),'identity_digest':physical_identity(quarantine),'content_digest':digest(old_snapshot['entries'],_deadline=deadline)})
   tree.assert_exact();current=_tree_snapshot(tree.root,b,backend.deadline);before={'path':str(tree.root),'identity_digest':physical_identity(tree.root),'content_digest':digest(current['entries'],_deadline=deadline)};backend.append('publish',rid,'intent',before=before);backend.tick('publish-before',tree.root);_publish(tree.root,final);published=True;_deadline_check(deadline)
   if isinstance(tree,_RenameCandidate):backend.namespace[str(tree.root)]=None
   backend.namespace[str(final)]=physical_identity(final);_directory_sync(final.parent,deadline=deadline);_deadline_check(deadline);backend.tick('publish-after',final)
   if _tree_snapshot(final,b,backend.deadline)['entries']!=current['entries']:raise SafeError('verification-failed')
   backend.append('publish',rid,'durable',before=before,after={'path':str(final),'identity_digest':physical_identity(final),'content_digest':digest(current['entries'],_deadline=deadline)})
  for row in iter_deadline(plan['root_publications'],deadline):
   rid=row['root_id'];backend.active_root=rid;final=Path(row['final_root']['path']);backend.append('verify',rid,'intent');backend.tick('readback-before',final);verification=_verify_final_root(backend,row,snapshots[rid]);root_verifications.append(verification);backend.tick('readback-after',final);backend.append('verify',rid,'durable',after={'path':str(final),'identity_digest':physical_identity(final),'content_digest':verification['content_digest']})
  backend.tick('receipt-before',backend.journal_root);_recheck_actual_links(backend)
  if _tree_snapshot(original,b,backend.deadline)!=original_snapshot:raise SafeError('source-drift')
  moved={p.root.relative_to(derived).as_posix() for p in iter_deadline(prepared.values(),deadline) if isinstance(p,_RenameCandidate)};expected_retained=[e for e in iter_deadline(derived_snapshot['entries'],deadline) if not any(e['path']==prefix or e['path'].startswith(prefix+'/') for prefix in iter_deadline(moved,deadline))]
  if _tree_snapshot(derived,b,backend.deadline)['entries']!=expected_retained:raise SafeError('source-drift')
  receipt={'schema':'trasporto-materialization-receipt-v1','evidence_scope':'fixture','binding_refs':refs,'plan_digest':digest(plan,_deadline=deadline),'authorization_digest':digest(authorization,_deadline=deadline),'quarantine_inventory_digest':digest(raw['inventory'],_deadline=deadline),'retained_unique_data_digest':raw['policy']['retained_unique_data_digest'],'root_verifications':root_verifications,'journal_head_digest':digest(backend.journal[-1],_deadline=deadline) if backend.journal else None,'status':'formal-runtime-materialized','formal_runtime_materialized':True,'operational_ready':False,'activation':False,'activation_allowed':False,'writers_started':[]};validate('MaterializationReceipt',receipt,_deadline=deadline);exclusive_json(backend.journal_root/'pending-receipt.json',receipt,_deadline=deadline);_directory_sync(backend.journal_root,deadline=deadline);_deadline_check(deadline);backend.tick('receipt-after',backend.journal_root);_recheck_actual_links(backend);exclusive_json(backend.journal_root/'receipt.json',receipt,_deadline=deadline);_directory_sync(backend.journal_root,deadline=deadline);_deadline_check(deadline);return receipt
 except BaseException as exc:
  # Preserve all transaction and unknown data. No automatic retry or rollback.
  if published:raise SafeError('publication-unknown') from None
  raise SafeError(str(exc) if isinstance(exc,SafeError) else 'materialization-refused') from None
 finally:
  fcntl.flock(lockfd,fcntl.LOCK_UN);os.close(lockfd)


class _RenameCandidate:
 def __init__(self,root,snapshot,backend):self.root=root;self.snapshot=snapshot;self.backend=backend
 def assert_exact(self):
  from .relocation import _tree_snapshot
  if _tree_snapshot(self.root,self.backend.budgets,self.backend.deadline)!=self.snapshot:raise SafeError('source-drift')


def _prepare_final_git(backend,prepared,snapshots):
 import os
 from .git_restore import GitBackend,prepare_git_publication
 from .relocation import _tree_snapshot
 specs=backend.plan['inputs']['manifest']['git_specs']
 if not specs:return
 if type(backend.git) is not GitBackend:raise SafeError('capability-unaccepted')
 selected={wt['location']['root_id'] for spec in iter_deadline(specs,backend.deadline) for wt in iter_deadline(spec['worktrees'],backend.deadline)};mapping={m['root_id']:m['staging_relative'] for m in iter_deadline(backend.plan['inputs']['policy']['root_map'],backend.deadline)};original=Path(backend.plan['inputs']['policy']['output_root']);stages={rid:prepared[rid].root for rid in iter_deadline(selected,backend.deadline)};future={r['root_id']:Path(r['final_root']['path']) for r in iter_deadline(backend.material_plan['root_publications'],backend.deadline) if r['root_id'] in selected};source={rid:original/mapping[rid] for rid in iter_deadline(selected,backend.deadline)};backend.git.deadline=backend.deadline;cap=backend.remaining_budgets();backend.git.budgets={k:min(v,cap[k]) for k,v in iter_deadline(backend.git.budgets.items(),backend.deadline)};changes=[]
 for spec in iter_deadline(specs,backend.deadline):
  main=spec['worktrees'][0];mainrid=main['location']['root_id'];common=source[mainrid]/main['location']['path']/'.git';future_common=future[mainrid]/main['location']['path']/'.git'
  for wt in iter_deadline(spec['worktrees'][1:],backend.deadline):
   rid=wt['location']['root_id'];current=source[rid]/wt['location']['path'];_,admin=backend.git._admin(current,common);tail=admin.relative_to(common);next_current=future[rid]/wt['location']['path'];next_admin=future_common/tail;changes.extend([(rid,wt['location']['path']+'/.git',('gitdir: '+os.path.relpath(next_admin,next_current)+'\n').encode()),(mainrid,(Path(main['location']['path'])/'.git'/tail/'gitdir').as_posix(),(str(next_current/'.git')+'\n').encode())])
 prepare_git_publication(specs,staging=backend.sandbox,destination=backend.sandbox,backend=backend.git,root_paths=stages,destination_root_paths=future,source_root_paths=source)
 for rid,rel,data in iter_deadline(changes,backend.deadline):
  entries={e['path']:e for e in iter_deadline(snapshots[rid]['entries'],backend.deadline)}
  if rel not in entries or entries[rel]['kind']!='file':raise SafeError('verification-failed')
  entries[rel].update(bytes=len(data),sha256=bytes_digest(data,_deadline=backend.deadline))
 for rid in iter_deadline(selected,backend.deadline):
  actual=_tree_snapshot(stages[rid],backend.budgets,backend.deadline)
  if actual['entries']!=snapshots[rid]['entries']:raise SafeError('verification-failed')
  if isinstance(prepared[rid],_RenameCandidate):prepared[rid].snapshot=actual


def _actual_root_environment(backend,row,snapshot):
 from .transport import _metadata
 from .inventory import physical_identity
 target=backend.supplied_evidence['environment_evidence'][0];tools=[];contexts=[];refs=backend.material_plan['inputs']['policy']['binding_refs'];root_identity=physical_identity(row['final_root']['path'])
 for resource in iter_deadline(target['resources'],backend.deadline):
  for hop in iter_deadline(resource['resolution_chain'],backend.deadline):
   path=Path(hop['path'])
   if hop['kind']!='file' or _metadata(path,backend.remaining_budgets()['max_artifact_bytes'],deadline=backend.deadline)['sha256']!=hop['sha256']:raise SafeError('environment-blocked')
   tools.append({'path':str(path),'sha256':hop['sha256']})
  for observed in iter_deadline(resource['context_results'],backend.deadline):
   selected=next((p for p in iter_deadline(backend.env_policy['evidence_inputs'],backend.deadline) if digest(p,_deadline=backend.deadline)==observed['evidence_digest']),None)
   if selected is None or selected['kind']!='context':raise SafeError('environment-blocked')
   contexts.append({'resource_id':resource['resource_id'],'context':observed['context'],'exact_argv':selected['payload']['exact_argv'],'resolved_sha256':observed['resolved_file_sha256'],'actual_root_identity_digest':root_identity})
 return {'root_id':row['root_id'],'path':row['final_root']['path'],'physical_identity_digest':root_identity,'tool_files':tools,'contexts':contexts,'selected_lock_digest':digest(target,_deadline=backend.deadline),'current_guard_digest':digest(backend.guard_reader(),_deadline=backend.deadline),'content_digest':digest(snapshot['entries'],_deadline=backend.deadline),'observed_at':backend.capture.clock()}

def _selected_external_targets(backend):
 """Read only constructor-selected owned fixture targets; never follow a link."""
 from .integrity import _lexical_path,contains
 from .inventory import physical_identity
 from .relocation import _tree_snapshot
 validate('Budget',backend.budgets,_deadline=backend.deadline)
 selected=backend.external_targets;entries=[e for layer in iter_deadline(backend.plan['inputs']['manifest']['layers'],backend.deadline) if layer['document']['kind']=='external-links' for e in iter_deadline(layer['document']['entries'],backend.deadline) if e['kind']=='symlink'];required={e['link_target'] for e in iter_deadline(entries,backend.deadline) if e['link_target'].startswith('/')};by_path=_unique(selected,lambda x:x['path'],deadline=backend.deadline)
 if set(by_path)!=required:raise SafeError('external-proof-required')
 result=[];b=backend.budgets
 for path,expected in iter_deadline(by_path.items(),backend.deadline):
  _deadline_check(backend.deadline);validate('SelectedExternalTarget',expected,_deadline=backend.deadline)
  # Lexical exclusion is checked BEFORE path inspection, let alone content I/O.
  target=_lexical_path(path)
  if backend.sandbox not in target.parents:raise SafeError('path-unsafe')
  target=safe_path(target,_deadline=backend.deadline)
  if not contains(backend.sandbox,target,strict=True,_deadline=backend.deadline) or any(overlaps(target,root,_deadline=backend.deadline) for root in iter_deadline([backend.journal_root,backend.plan['inputs']['policy']['output_root'],*[r[k]['path'] for r in iter_deadline(backend.material_plan['root_publications'],backend.deadline) for k in iter_deadline(('source_staging_root','final_root','quarantine_root'),backend.deadline) if r[k] is not None],*backend.material_plan['inputs']['policy']['forbidden_roots'],*[r['source_path'] for r in iter_deadline(backend.plan['inputs']['inventory']['roots'],backend.deadline)]],backend.deadline)):raise SafeError('path-unsafe')
  try:before=physical_identity(target);parent=physical_identity(target.parent)
  except OSError:raise SafeError('external-proof-required') from None
  if before!=expected['physical_identity_digest'] or parent!=expected['parent_identity_digest']:raise SafeError('external-proof-required')
  remaining_items=min(b['max_items'],backend.capture_policy['budgets']['max_entries'])-backend.external_work_items;remaining_bytes=min(b['max_total_input_bytes'],backend.plan['inputs']['policy']['budgets']['max_plaintext_bytes'],backend.capture_policy['budgets']['max_source_bytes'])-backend.external_work_bytes
  if remaining_items<1 or remaining_bytes<0:raise SafeError('budget-exceeded')
  limits=dict(b,max_depth=min(b['max_depth'],backend.capture_policy['budgets']['max_depth']),max_items=remaining_items,max_output_bytes=min(b['max_output_bytes'],remaining_bytes));
  try:snap=_tree_snapshot(target,limits,backend.deadline)
  except OSError:raise SafeError('external-proof-required') from None
  if snap['entries'][0]['kind'] not in ('file','directory'):raise SafeError('path-unsafe')
  backend.external_work_items+=len(snap['entries']);backend.external_work_bytes+=snap['total_bytes'];
  try:actual={'path':str(target),'physical_identity_digest':physical_identity(target),'parent_identity_digest':physical_identity(target.parent),'content_digest':digest(snap['entries'],_deadline=backend.deadline),'identity_vector_digest':digest(snap['identities'],_deadline=backend.deadline)}
  except OSError:raise SafeError('external-proof-required') from None
  if actual!=expected or actual['physical_identity_digest']!=before or actual['parent_identity_digest']!=parent:raise SafeError('external-proof-required')
  _deadline_check(backend.deadline);result.append(actual)
 return result


def _actual_links(backend,root_paths):
 """Exact inherited key/text/kind/availability vector at the current root paths."""
 import os,stat
 from .restore import _link_vector
 from .integrity import contains
 entries=[e for layer in iter_deadline(backend.plan['inputs']['manifest']['layers'],backend.deadline) if layer['document']['kind']=='external-links' for e in iter_deadline(layer['document']['entries'],backend.deadline) if e['kind']=='symlink'];expected=_unique(backend.plan['inputs']['policy']['external_links'],lambda x:(x['key']['root_id'],x['key']['path']),deadline=backend.deadline);keys={(e['key']['root_id'],e['key']['path']) for e in iter_deadline(entries,backend.deadline)}
 if keys!=set(expected) or len(keys)!=len(entries):raise SafeError('coverage-conflict')
 out=[]
 for e in iter_deadline(entries,backend.deadline):
  _deadline_check(backend.deadline);rid=e['key']['root_id']
  if rid not in root_paths:continue
  root=safe_path(root_paths[rid],_deadline=backend.deadline);link=root/e['key']['path'];safe_path(link.parent,_deadline=backend.deadline);info=link.lstat()
  if not stat.S_ISLNK(info.st_mode) or stat.S_IMODE(info.st_mode)!=e['mode'] or os.readlink(link)!=e['link_target']:raise SafeError('verification-failed')
  if not e['link_target'].startswith('/'):
   target=Path(os.path.normpath(str(link.parent/e['link_target'])))
   if not contains(root,target,_deadline=backend.deadline):raise SafeError('path-unsafe')
   safe_path(target,_deadline=backend.deadline)
  actual=_link_vector(e,root);_deadline_check(backend.deadline)
  if actual!=expected[(rid,e['key']['path'])] or actual['available'] is not True:raise SafeError('external-proof-required')
  out.append(actual)
 return out


def _recheck_actual_links(backend):
 from .inventory import physical_identity
 from .relocation import _tree_snapshot
 paths={r['root_id']:Path(r['final_root']['path']) for r in iter_deadline(backend.material_plan['root_publications'],backend.deadline)};external=_selected_external_targets(backend);actual=_actual_links(backend,paths);proofs=_unique(backend.proofs,lambda p:p['actual_root_identity'],deadline=backend.deadline)
 if len(proofs)!=len(paths):raise SafeError('verification-failed')
 for rid,path in iter_deadline(paths.items(),backend.deadline):
  _deadline_check(backend.deadline);proof=proofs.get(physical_identity(path))
  if proof is None or proof['external_targets']!=external or proof['link_vector']!=[x for x in iter_deadline(actual,backend.deadline) if x['key']['root_id']==rid] or _tree_snapshot(path,backend.budgets,backend.deadline)['entries']!=proof['full_entries']:raise SafeError('source-drift')
 backend._current();return actual


def _verify_final_root(backend,row,source_snapshot):
 from .relocation import _tree_snapshot
 from .inventory import physical_identity
 from . import capture_backends,quarantine
 final=Path(row['final_root']['path']);snap=_tree_snapshot(final,backend.budgets,backend.deadline)
 if snap['entries']!=source_snapshot['entries']:raise SafeError('verification-failed')
 mapping={r['root_id']:Path(r['final_root']['path']) for r in iter_deadline(backend.material_plan['root_publications'],backend.deadline)};dbs=[];target_proofs=[];native_expected={r['database_id']:r['readback'] for r in iter_deadline(backend.result['native_readbacks'],backend.deadline)}
 for db in iter_deadline(backend.plan['inputs']['inventory']['databases'],backend.deadline):
  if db['key']['root_id']!=row['root_id']:continue
  backend.tick('native-readback-before',final);path=final/db['key']['path'];b=backend.remaining_budgets();actual=quarantine.describe(path,budgets=b,deadline=backend.deadline)['readback'] if db['database_type']=='quarantine-schema2' else capture_backends.readback_database(path,db,budgets=b,scratch_root=backend.journal_root,deadline=backend.deadline)
  if db['database_type']=='quarantine-schema2':target_proofs.append(_fresh_quarantine_target(backend,db,path,actual))
  elif actual!=native_expected[db['database_id']]:raise SafeError('verification-failed')
  dbs.append({'database_id':db['database_id'],'physical_identity_digest':physical_identity(path),'readback':actual});backend.tick('native-readback-after',final)
 specs=backend.plan['inputs']['manifest']['git_specs'];git_observation=[]
 if specs:
  from .git_restore import verify_git_publication
  backend.git.deadline=backend.deadline;b=backend.remaining_budgets();backend.git.budgets={k:min(v,b[k]) for k,v in iter_deadline(backend.git.budgets.items(),backend.deadline)};selected={wt['location']['root_id'] for spec in iter_deadline(specs,backend.deadline) for wt in iter_deadline(spec['worktrees'],backend.deadline)};verify_git_publication(specs,destination=backend.sandbox,backend=backend.git,root_paths={rid:mapping[rid] for rid in iter_deadline(selected,backend.deadline)})
  for spec in iter_deadline(specs,backend.deadline):
   first=spec['worktrees'][0];main=mapping[first['location']['root_id']]/first['location']['path'];config=backend.git._config(main/'.git',main/'.git')
   if config!=spec['config']:raise SafeError('verification-failed')
   git_observation.append({'repository_id':spec['repository_id'],'actual_refs':backend.git._refs(main),'config':config,'paths':[str(mapping[wt['location']['root_id']]/wt['location']['path']) for wt in iter_deadline(spec['worktrees'],backend.deadline)]})
 external_targets=_selected_external_targets(backend);link_vector=_actual_links(backend,{row['root_id']:final})
 environment=_actual_root_environment(backend,row,snap)
 if _tree_snapshot(final,backend.budgets,backend.deadline)['entries']!=snap['entries']:raise SafeError('source-drift')
 proof={'schema':'trasporto-actual-fixture-root-observation-v1','actual_root_identity':physical_identity(final),'full_entries':snap['entries'],'external_targets':external_targets,'link_vector':link_vector,'guard':digest(backend.guard,_deadline=backend.deadline),'environment':environment,'databases':dbs,'target_proofs':target_proofs,'git':git_observation,'generation_join':backend.supplied_evidence['target_proof_inputs']['generation_join']};validate('ActualRootObservation',proof,_deadline=backend.deadline);_persist_observation(backend,'actual-root-'+row['root_id']+'.json',proof);backend.proofs.append(proof)
 result={'root_id':row['root_id'],'physical_identity_digest':physical_identity(final),'content_digest':digest(snap['entries'],_deadline=backend.deadline),'database_readback_digest':digest(dbs,_deadline=backend.deadline),'workspace_readback_digest':digest(git_observation,_deadline=backend.deadline),'relocation_digest':digest(backend.relocation,_deadline=backend.deadline),'environment_digest':digest(environment,_deadline=backend.deadline),'inventory_digest':backend.material_plan['inputs']['policy']['inventory_digest'],'guard_subject_digest':digest(backend.guard,_deadline=backend.deadline),'new_target_proof_digest':digest(proof,_deadline=backend.deadline)};validate('RootVerification',result,_deadline=backend.deadline);return result

def _persist_observation(backend,name,value):
 from .integrity import exclusive_json
 from .quarantine import _directory_sync
 from .transport import _metadata
 relative(name);data=canonical(value,_deadline=backend.deadline)+b'\n';size=len(data)
 if size>backend.budgets['max_document_bytes'] or backend.metadata_bytes+size>backend.budgets['max_log_bytes'] or backend.metadata_bytes+backend.scratch_bytes+size>backend.budgets['max_scratch_bytes']:raise SafeError('budget-exceeded')
 backend.tick('proof-write-before',backend.journal_root);path=backend.journal_root/name;exclusive_json(path,value,_deadline=backend.deadline);backend.metadata_bytes+=size;_directory_sync(backend.journal_root,deadline=backend.deadline);_deadline_check(backend.deadline);backend.tick('proof-write-after',backend.journal_root);return {'path':name,**_metadata(path,backend.budgets['max_document_bytes'],deadline=backend.deadline)}

def _fresh_quarantine_target(backend,db,path,actual):
 from . import quarantine
 from .restore import ProjectionExecutionContext,verify_projection_readback
 from .inventory import physical_identity
 from .transport import _metadata
 from .integrity import read_json
 if type(backend.quarantine) is not quarantine.QuarantineCaptureBackend:raise SafeError('capability-unaccepted')
 entries=backend.plan['inputs']['manifest']['native_generation']['document']['entries'];entry=next(e for e in iter_deadline(entries,backend.deadline) if e['database_id']==db['database_id']);refs=backend.material_plan['inputs']['policy']['binding_refs'];selected=[x['document'] for x in iter_deadline(backend.material_plan['inputs']['restored']['projection_proof_refs'],backend.deadline) if x['document']['raw_artifact']==entry['artifact']]
 if len(selected)!=1:raise SafeError('target-proof-required')
 previous=selected[0];raw=Path(backend.plan['inputs']['policy']['output_root'])/'_audit'/(db['database_id']+'-raw.sqlite');rawmeta=_metadata(raw,backend.remaining_budgets()['max_artifact_bytes'],deadline=backend.deadline);rawvector={r['path']:r['sha256'] for r in iter_deadline(backend.trusted_files,backend.deadline)}
 if rawvector.get(str(raw))!=rawmeta['sha256']:raise SafeError('binding-mismatch')
 before=quarantine.describe(raw,budgets=backend.remaining_budgets(),deadline=backend.deadline)['readback'];expected=next(r['readback'] for r in iter_deadline(backend.result['native_readbacks'],backend.deadline) if r['database_id']==db['database_id']);a={t['name']:t for t in iter_deadline(before['tables'],backend.deadline)};z={t['name']:t for t in iter_deadline(actual['tables'],backend.deadline)}
 if before!=expected or before['schema_digest']!=actual['schema_digest'] or a['quarantined_databases']!=z['quarantined_databases'] or z['agent_integrity_verifications']['rows']!=0 or z['quarantined_databases']['rows']!=0:raise SafeError('target-proof-required')
 roots=[{'root_id':r['root_id'],'path':r['final_root']['path'],'identity_digest':physical_identity(r['final_root']['path'])} for r in iter_deadline(backend.material_plan['root_publications'],backend.deadline)];formal=digest(roots,_deadline=backend.deadline);identity=physical_identity(path);now=backend.capture.clock();code=_metadata(Path(quarantine.__file__).resolve(),8*1024*1024,deadline=backend.deadline)['sha256'];transform=digest({'schema':'trasporto-quarantine-clear-cache-policy-v1','statement':'DELETE FROM agent_integrity_verifications','amendment_digest':backend.capture_policy['approved_amendment_digest']},_deadline=backend.deadline)
 if (previous['raw_generation_sha256'],previous['transform_code_sha256'],previous['transform_policy_digest'],previous['decision_rows_after_digest'])!=(backend.plan['inputs']['manifest']['capture_set']['document']['native_generation']['sha256'],code,transform,z['quarantined_databases']['typed_rows_digest']):raise SafeError('binding-mismatch')
 context={'schema':'trasporto-projection-context-v1','binding':refs['binding'],'raw_generation_sha256':previous['raw_generation_sha256'],'raw_artifact':entry['artifact'],'raw_restore':{'path':'_audit/'+raw.name,**rawmeta},'provider_id':quarantine.PROVIDER_ID,'schema_contract_digest':quarantine.SCHEMA_CONTRACT,'provider_policy_digest':digest(backend.capture_policy,_deadline=backend.deadline),'transform_id':previous['transform_id'],'transform_code_sha256':code,'transform_policy_digest':transform,'target_identity_digest':refs['binding']['target_identity_digest'],'formal_roots_digest':formal,'physical_database_identity_digest':identity,'observed':{'start':now,'end':now}}
 backend.quarantine.projection_context=ProjectionExecutionContext(capture_context=backend.capture,capture_policy=backend.capture_policy,expected_context=context,budgets=backend.remaining_budgets(),deadline=backend.deadline,_supervisor_budgets=backend.budgets,_restore_budget=backend.plan['inputs']['policy']['budgets']);verified=verify_projection_readback(raw,path,context=context,backend=backend.quarantine);vf=_persist_observation(backend,db['database_id']+'-actual-verification.json',verified);projection=json_copy(previous,_deadline=backend.deadline);projection.update(projection_artifact=verified['projection_artifact'],formal_roots_digest=formal,physical_database_identity_digest=identity,independent_verification=vf);layers.validate('Projection',projection,_deadline=backend.deadline,_capture=True);quarantine.verify_projection_data(projection,verification=verified,raw_generation_sha256=context['raw_generation_sha256'],raw_artifact=entry['artifact'],expected_transform_code_sha256=code,expected_transform_policy_digest=transform,_deadline=backend.deadline);pf=_persist_observation(backend,db['database_id']+'-actual-projection.json',projection)
 observation={'schema':'trasporto-final-quarantine-observation-v1','binding_refs':refs,'root_id':db['key']['root_id'],'path':str(path),'physical_database_identity_digest':identity,'formal_roots_digest':formal,'raw_file':{'path':str(raw),'sha256':rawmeta['sha256']},'raw_readback':before,'projected_readback':actual,'guard_subject_digest':digest(backend.guard_reader(),_deadline=backend.deadline),'generation_join':backend.supplied_evidence['target_proof_inputs']['generation_join'],'observed_at':backend.capture.clock()};validate('FinalQuarantineObservation',observation,_deadline=backend.deadline);rawfile=_persist_observation(backend,db['database_id']+'-actual-raw-observation.json',observation)
 proof={'schema':'trasporto-quarantine-target-proof-v1','binding':refs['binding'],'projection_receipt_sha256':pf['sha256'],'projection_artifact_sha256':projection['projection_artifact']['sha256'],'target_identity_digest':refs['binding']['target_identity_digest'],'formal_roots_digest':formal,'physical_database_identity_digest':identity,'checked':{'start':now,'end':backend.capture.clock()},'expires_at':min(backend.capture_policy['expires_at'],backend.material_plan['inputs']['policy']['expires_at'],backend.grant['expires_at']),'checks':actual['checks'],'cache_nonreuse_verified':True,'unresolved_decision_count':z['quarantined_databases']['rows'],'producer_id':'trasporto-fixture-actual-root-reader','raw_observation_sha256':rawfile['sha256']};layers.validate('TargetProof',proof,_deadline=backend.deadline,_capture=True);tf=_persist_observation(backend,db['database_id']+'-actual-target-proof.json',proof);quarantine.evaluate_target_readiness_data(projection,trusted_projection_sha256=pf['sha256'],proof=proof,trusted_target_proof_sha256=tf['sha256'],expected_target_identity_digest=refs['binding']['target_identity_digest'],expected_formal_roots_digest=formal,expected_physical_database_identity_digest=identity,expected_producer_id='trasporto-fixture-actual-root-reader',binding=refs['binding'],policy=dict(backend.capture_policy,now=backend.capture.clock()),_deadline=backend.deadline);return proof

def inspect_fixture_journal(plan,*,trusted_plan_digest,trusted_journal_head_digest,backend):
 started=time.monotonic()
 return _inspect_fixture_journal(plan,trusted_plan_digest=trusted_plan_digest,trusted_journal_head_digest=trusted_journal_head_digest,backend=backend,started=started)

def _inspect_fixture_journal(plan,*,trusted_plan_digest,trusted_journal_head_digest,backend,started,deadline=None):
 """Read-only exact-head inspection. An unresolved journal never resumes work."""
 import os,fcntl,re
 from .integrity import read_json
 from .transport import _metadata
 if type(backend) is not FixtureBackend:raise SafeError('capability-unaccepted')
 candidates=[(_budget_record(backend.plan,'inputs','policy','budgets'),'total_seconds'),(_budget_record(backend.capture_policy,'budgets'),'deadline_seconds'),(_budget_record(plan,'inputs','policy','budgets'),'total_seconds')]
 if backend.budgets is not None:candidates.append((backend.budgets,'total_seconds'))
 deadline=_operation_deadline(started,*candidates,deadline=min(deadline,backend.deadline) if deadline is not None and backend.deadline is not None else deadline if deadline is not None else backend.deadline)
 validate('MaterializationPlan',plan,_deadline=deadline)
 if type(backend) is not FixtureBackend or digest(plan,_deadline=deadline)!=trusted_plan_digest:raise SafeError('binding-mismatch')
 if trusted_journal_head_digest is not None and (type(trusted_journal_head_digest) is not str or re.fullmatch('[a-f0-9]{64}',trusted_journal_head_digest) is None):raise SafeError('binding-mismatch')
 b=backend.budgets or plan['inputs']['policy']['budgets'];deadline=min(deadline,started+b['total_seconds']);root=safe_path(backend.journal_root,_deadline=deadline);dbids=[d['database_id'] for d in iter_deadline(backend.plan['inputs']['inventory']['databases'],deadline)];rids=[r['root_id'] for r in iter_deadline(plan['root_publications'],deadline)];allowed={'transaction.lock','pending-receipt.json','receipt.json'}|{'actual-root-'+rid+'.json' for rid in iter_deadline(rids,deadline)}|{dbid+'-actual-'+suffix+'.json' for dbid in iter_deadline(dbids,deadline) for suffix in iter_deadline(('verification','projection','raw-observation','target-proof'),deadline)};entries=[];total=0;names=sorted(p.name for p in iter_deadline(root.iterdir(),deadline))
 if len(names)>b['max_items']:raise SafeError('budget-exceeded')
 fd=os.open(root/'transaction.lock',os.O_RDONLY|os.O_NOFOLLOW)
 try:
  fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
  for name in iter_deadline(names,deadline):
   if time.monotonic()>=deadline:raise SafeError('budget-exceeded')
   numbered=re.fullmatch('[0-9]{6}\\.json',name) is not None
   if name not in allowed and not numbered:raise SafeError('journal-unknown')
   meta=_metadata(root/name,b['max_document_bytes'],deadline=deadline);total+=meta['bytes']
   if total>b['max_log_bytes']:raise SafeError('budget-exceeded')
   if numbered:
    if name!=str(len(entries)).zfill(6)+'.json':raise SafeError('journal-invalid')
    entry=read_json(root/name,max_bytes=b['max_document_bytes'],_deadline=deadline);validate('JournalEntry',entry,_deadline=deadline)
    if entry['sequence']!=len(entries) or entry['previous_entry_digest']!=(digest(entries[-1],_deadline=deadline) if entries else None) or entry['plan_digest']!=trusted_plan_digest or entry['binding_refs']!=plan['inputs']['policy']['binding_refs']:raise SafeError('journal-invalid')
    entries.append(entry)
  head=digest(entries[-1],_deadline=deadline) if entries else None
  if head!=trusted_journal_head_digest:raise SafeError('binding-mismatch')
  pending=None;position=0;completed={};publications={r['root_id']:r for r in iter_deadline(plan['root_publications'],deadline)}
  for entry in iter_deadline(entries,deadline):
   _deadline_check(deadline)
   pair=(entry['action'],entry['root_id']);expected=plan['actions'][position] if position<len(plan['actions']) else None
   if expected is None or pair!=(expected['kind'],expected['root_id']):raise SafeError('journal-invalid')
   if entry['status']=='intent':
    if pending is not None:raise SafeError('journal-invalid')
    pending=entry
   elif entry['status']=='durable':
    if pending is None or (pending['action'],pending['root_id'])!=pair or pending['expected_before']!=entry['expected_before'] or entry['observed_after'] is None:raise SafeError('journal-invalid')
    after=entry['observed_after'];row=publications[entry['root_id']]
    if entry['action'] in ('publish','verify') and after['path']!=row['final_root']['path'] or entry['action']=='quarantine' and (row['quarantine_root'] is None or after['path']!=row['quarantine_root']['path']):raise SafeError('journal-invalid')
    completed[pair]=entry;pending=None;position+=1
   else:pending=entry;break
  blockers=[]
  if pending is not None or position!=len(plan['actions']):blockers.append('unresolved-journal')
  if backend.material_plan!=plan or backend.supplied_evidence is None:blockers.append('fresh-current-context-required')
  out={'schema':'trasporto-fixture-recovery-plan-v1','plan_digest':trusted_plan_digest,'journal_head_digest':head,'actions':[],'blockers':blockers,'executable':False,'activation':False,'writers_started':[]};validate('RecoveryPlan',out,_deadline=deadline);return out
 finally:
  fcntl.flock(fd,fcntl.LOCK_UN);os.close(fd)

def plan_fixture_withdrawal(plan,*,trusted_plan_digest,trusted_journal_head_digest,backend):
 """Fresh, fully read-back fixture proposal only. No filesystem change API."""
 started=time.monotonic()
 if type(backend) is not FixtureBackend:raise SafeError('capability-unaccepted')
 candidates=[(_budget_record(plan,'inputs','policy','budgets'),'total_seconds'),(_budget_record(backend.plan,'inputs','policy','budgets'),'total_seconds'),(_budget_record(backend.capture_policy,'budgets'),'deadline_seconds')]
 if backend.budgets is not None:candidates.append((backend.budgets,'total_seconds'))
 deadline=_operation_deadline(started,*candidates,deadline=backend.deadline)
 from .relocation import _tree_snapshot
 from .inventory import physical_identity
 from .integrity import read_json
 inspected=_inspect_fixture_journal(plan,trusted_plan_digest=trusted_plan_digest,trusted_journal_head_digest=trusted_journal_head_digest,backend=backend,started=started,deadline=deadline)
 if inspected['blockers']:return inspected
 backend.tick('withdrawal-proposal-before',backend.journal_root);receipt=read_json(backend.journal_root/'receipt.json',max_bytes=backend.budgets['max_document_bytes'],_deadline=deadline);validate('MaterializationReceipt',receipt,_deadline=deadline)
 if receipt['plan_digest']!=trusted_plan_digest or receipt['journal_head_digest']!=trusted_journal_head_digest or receipt['authorization_digest']!=digest(backend.grant,_deadline=deadline) or receipt['status']!='formal-runtime-materialized':raise SafeError('binding-mismatch')
 proofs={r['root_id']:r for r in iter_deadline(receipt['root_verifications'],deadline)};actions=[]
 for row in iter_deadline(plan['root_publications'],deadline):
  rid=row['root_id'];final=Path(row['final_root']['path']);snapshot=_tree_snapshot(final,backend.budgets,deadline);proof=read_json(backend.journal_root/('actual-root-'+rid+'.json'),max_bytes=backend.budgets['max_document_bytes'],_deadline=deadline);validate('ActualRootObservation',proof,_deadline=deadline)
  if rid not in proofs or proofs[rid]['physical_identity_digest']!=physical_identity(final) or proofs[rid]['content_digest']!=digest(snapshot['entries'],_deadline=deadline) or proofs[rid]['new_target_proof_digest']!=digest(proof,_deadline=deadline) or proof['full_entries']!=snapshot['entries']:raise SafeError('source-drift')
  q=row['quarantine_root'];identity=None
  if q is not None:
   inventory=next(r for r in iter_deadline(plan['inputs']['inventory'],deadline) if r['root_id']==rid);actual=_tree_snapshot(q['path'],backend.budgets,deadline)
   if actual['entries']!=inventory['entries']:raise SafeError('source-drift')
   identity=physical_identity(q['path'])
  actions.append({'root_id':rid,'kind':'propose-fixture-withdrawal','final_path':str(final),'expected_final_identity_digest':physical_identity(final),'quarantine_path':q['path'] if q else None,'expected_quarantine_identity_digest':identity})
 backend.tick('withdrawal-proposal-after',backend.journal_root);inspected['actions']=actions;validate('RecoveryPlan',inspected,_deadline=deadline);return inspected
