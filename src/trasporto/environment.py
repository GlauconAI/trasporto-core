"""Selected fixed-probe environment joins and inert plans, never machine actions."""
import copy,re,time
from .relocation import validate,_unique,_work_bound,_deadline_check,_operation_deadline,_budget_record
from .integrity import SafeError,canonical,digest,json_copy,bytes_digest,iter_deadline
from . import capture,evidence

CONTEXTS=('fish-login','zsh-login','agent-exec','gateway-config')

def _exact_contexts(values):
 if type(values) is not list or len(values)!=4 or set(values)!=set(CONTEXTS):raise SafeError('context-set-mismatch')

def _version(value):
 if type(value) is not str or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',value) is None:raise SafeError('version-unknown')
 return tuple(map(int,value.split('.')))

def _engines(version,expression):
 """Bounded selected Node semver subset; unsupported syntax refuses."""
 v=_version(version)
 if type(expression) is not str or not 1<=len(expression)<=256:return False
 for disjunction in expression.split('||'):
  ok=True
  for term in disjunction.strip().split():
   match=re.fullmatch(r'(>=|<=|>|<|\^|~|=)?([0-9]+(?:\.[0-9]+){0,2})',term)
   if not match:return False
   op=match[1] or '='
   if match[2].count('.')<2 and not (op=='<' and match[2].count('.')==0):return False
   other=_version(match[2]+'.0'*(2-match[2].count('.')));checks={'=':v==other,'>=':v>=other,'<=':v<=other,'>':v>other,'<':v<other,'^':v>=other and (v[0]==other[0] if other[0] else v[:2]==other[:2] if other[1] else v==other),'~':v>=other and v[:2]==other[:2]};ok=ok and checks[op]
  if disjunction.strip() and ok:return True
 return False

class EnvironmentProbe:
 """Fixed constructor-selected reader/byte provenance; JSON cannot choose code."""
 def __init__(self,*,reader,selected_raw_digests,capture_context,capture_policy,host_identity_digest,scope):
  if not callable(reader) or type(capture_context) is not capture.CaptureExecutionContext or scope not in ('fixture','generated-real-tool') or not selected_raw_digests:raise SafeError('capability-unaccepted')
  capture.validate('Policy',capture_policy)
  self.reader=reader;self.selected=tuple(selected_raw_digests);self.capture=capture_context;self.capture_policy=copy.deepcopy(capture_policy);self.host=host_identity_digest;self.scope=scope;self.calls=0
 def read(self,selection,refs,deadline,*,budgets=None,_current_proof=None):
  if time.monotonic()>=deadline or refs['binding']!=self.capture.binding:raise SafeError('binding-mismatch')
  from .layers import check_packet
  check_packet(refs['binding'],deadline=deadline);_deadline_check(deadline)
  if _current_proof is not None:
   from .s06_validation import _CurrentSnapshot
   if type(_current_proof) is not _CurrentSnapshot:raise SafeError('capability-unaccepted')
   _current_proof.environment_current(self.capture,refs['binding'],self.capture_policy,deadline,budgets)
  elif budgets is None:self.capture.check_current(refs['binding'],'environment-probe',self.capture_policy)
  else:
   from .s06_validation import _check_current
   _check_current(self.capture,refs['binding'],'environment-probe',self.capture_policy,deadline=deadline,budgets=budgets)
  _deadline_check(deadline);self.calls+=1;raw=self.reader(json_copy(selection,_deadline=deadline));_deadline_check(deadline);validate('EnvironmentLock',raw,_deadline=deadline)
  if digest(raw,_deadline=deadline) not in self.selected or raw['selection']!=selection or raw['binding_refs']!=refs or raw['host_identity_digest']!=self.host or raw['evidence_scope']!=self.scope:raise SafeError('binding-mismatch')
  if time.monotonic()>=deadline:raise SafeError('budget-exceeded')
  return json_copy(raw,_deadline=deadline)

def capture_environment(selection,*,probe,binding,policy):
 started=time.monotonic()
 if type(probe) is not EnvironmentProbe:raise SafeError('capability-unaccepted')
 deadline=started+probe.capture_policy['budgets']['deadline_seconds'];_deadline_check(deadline)
 try:selected=_budget_record(policy,'budgets')
 except (KeyError,TypeError):raise SafeError('invalid-schema') from None
 deadline=_operation_deadline(started,(selected,'total_seconds'),deadline=deadline);validate('EnvironmentPolicy',policy,_deadline=deadline)
 validate('Selection',selection,_deadline=deadline);validate('BindingRefs',binding,_deadline=deadline);_exact_contexts(selection['contexts']);_work_bound([selection,binding,policy],policy['budgets'],deadline)
 if binding!=policy['binding_refs']:raise SafeError('capability-unaccepted')
 raw=probe.read(selection,binding,deadline,budgets=policy['budgets']);clock_value=probe.capture.clock();_deadline_check(deadline);now=evidence.timestamp(clock_value)
 if not evidence.timestamp(raw['observed_at'])<=now<evidence.timestamp(raw['expires_at']) or (now-evidence.timestamp(raw['observed_at'])).total_seconds()>policy['budgets']['freshness_seconds'] or now>=evidence.timestamp(policy['expires_at']):raise SafeError('binding-mismatch')
 _deadline_check(deadline);return raw

def compare_environment(source,target,*,policy):
 started=time.monotonic()
 try:budget=_budget_record(policy,'budgets')
 except (KeyError,TypeError):raise SafeError('invalid-schema') from None
 deadline=_operation_deadline(started,(budget,'total_seconds'))
 return _compare_environment(source,target,policy=policy,deadline=deadline)

def _compare_environment(source,target,*,policy,deadline=None):
 _deadline_check(deadline)
 for value in iter_deadline((source,target),deadline):validate('EnvironmentLock',value,_deadline=deadline);validate('BindingRefs',value['binding_refs'],_deadline=deadline)
 validate('EnvironmentPolicy',policy,_deadline=deadline);validate('BindingRefs',policy['binding_refs'],_deadline=deadline);_exact_contexts(policy['required_contexts']);_work_bound([source,target,policy],policy['budgets'],deadline)
 if source['selection']!=target['selection'] or source['binding_refs']!=target['binding_refs'] or source['binding_refs']!=policy['binding_refs'] or (digest(source,_deadline=deadline),digest(target,_deadline=deadline))!=(policy['source_lock_digest'],policy['target_lock_digest']):raise SafeError('binding-mismatch')
 selected=_unique(source['selection']['resources'],lambda r:r['resource_id'],deadline=deadline);left=_unique(source['resources'],lambda r:r['resource_id'],deadline=deadline);right=_unique(target['resources'],lambda r:r['resource_id'],deadline=deadline);vp=_unique(policy['version_policies'],lambda r:r['resource_id'],deadline=deadline);_exact_contexts(source['selection']['contexts'])
 if not set(selected)==set(left)==set(right)==set(vp):raise SafeError('selection-set-mismatch')
 if target['host_identity_digest']!=policy['binding_refs']['binding']['target_identity_digest'] or source['host_identity_digest']!=policy['binding_refs']['binding']['source_identity_digest']:raise SafeError('binding-mismatch')
 proofs={}
 for p in iter_deadline(policy['evidence_inputs'],deadline):
  _deadline_check(deadline)
  validate('EnvironmentProof',p,_deadline=deadline);key=digest(p,_deadline=deadline)
  if key in proofs:raise SafeError('duplicate-record')
  proofs[key]=p
 if len(set(policy['accepted_evidence_digests']))!=len(policy['accepted_evidence_digests']) or set(proofs)!=set(policy['accepted_evidence_digests']):raise SafeError('evidence-selection-mismatch')
 findings=[]
 def finding(rid,code,required=True,proof=()):
  findings.append({'finding_id':'finding-'+str(len(findings)),'resource_id':rid,'code':code,'required':required,'status':'open','evidence_digests':list(proof)})
 def proof(ref,kind,lock,subject=None):
  p=proofs.get(ref)
  if p is None or p['kind']!=kind or p['binding_refs']!=lock['binding_refs'] or p['architecture']!=lock['architecture'] or p['scope'] not in ('fixture','generated-real-tool') or subject is not None and p['subject_digest']!=subject:return None
  now=evidence.timestamp(lock['observed_at'])
  if not evidence.timestamp(p['observed_at'])<=now<evidence.timestamp(p['expires_at']) or (now-evidence.timestamp(p['observed_at'])).total_seconds()>policy['budgets']['freshness_seconds']:return None
  return p
 for lock in iter_deadline((source,target),deadline):
  _deadline_check(deadline)
  if lock['evidence_scope'] not in ('fixture','generated-real-tool') or evidence.timestamp(lock['observed_at'])>=evidence.timestamp(lock['expires_at']) or evidence.timestamp(lock['observed_at'])>=evidence.timestamp(policy['expires_at']):finding('environment','evidence-scope-or-expiry')
  shell=lock['shell']
  if shell['terminal_override_kind'] in ('custom-command','unknown') or shell['terminal_override_kind']=='shell' and shell['terminal_override_shell'] is None:finding('shell','terminal-override-unresolved')
  for name in iter_deadline(('fish','zsh'),deadline):
   _deadline_check(deadline)
   plugins=_unique(shell[name]['plugin_sources'],lambda x:x['id'],deadline=deadline)
   if set(plugins)!=set(x['id'] for x in iter_deadline(source['shell'][name]['plugin_sources'],deadline)):finding('shell','plugin-source-mismatch')
   if shell[name]['plugin_sources']!=source['shell'][name]['plugin_sources'] or any(shell[name][k]!=source['shell'][name][k] for k in iter_deadline(('functions_digest','aliases_digest','completions_digest','reviewed_config_digest'),deadline)):finding('shell','reviewed-configuration-drift')
  actual=_unique(lock['resources'],lambda r:r['resource_id'],deadline=deadline)
  for rid,item in iter_deadline(actual.items(),deadline):
   _deadline_check(deadline)
   req=selected[rid]['required'];subject=digest({'resource_id':rid,'host_identity_digest':lock['host_identity_digest']},_deadline=deadline)
   if item['status']!='passed':finding(rid,item['status'],req);continue
   if any(item[k] is None for k in iter_deadline(('version','architecture','install_source','source_revision','build_manifest_digest','toolchain_digest'),deadline)) or not item['resolution_chain'] or not item['lock_digests']:finding(rid,'incomplete-provenance',req);continue
   if item['architecture']!=lock['architecture'] or any(h['architecture']!=lock['architecture'] for h in iter_deadline(item['resolution_chain'],deadline)):finding(rid,'architecture-mismatch',req)
   refs=_unique(item['capability_evidence'],lambda r:r['sha256'],deadline=deadline);tool=item['resolution_chain'][-1]['sha256'];provenances=[]
   for refrow in iter_deadline(refs.values(),deadline):
    _deadline_check(deadline)
    p=proof(refrow['sha256'],'provenance',lock,subject)
    if p and refrow['subject_digest']==p['subject_digest'] and refrow['observed_at']==p['observed_at'] and refrow['expires_at']==p['expires_at'] and refrow['scope']==p['scope'] and tool in p['tool_digests']:provenances.append(p)
   expected={k:item[k] for k in iter_deadline(('resource_id','install_source','source_revision','build_manifest_digest','toolchain_digest','lock_digests'),deadline)}
   if not any(p['payload']==expected for p in iter_deadline(provenances,deadline)):finding(rid,'provenance-proof-required',req)
   contexts=_unique(item['context_results'],lambda c:c['context'],deadline=deadline);_exact_contexts(list(contexts))
   for context,c in iter_deadline(contexts.items(),deadline):
    _deadline_check(deadline)
    p=proof(c['evidence_digest'],'context',lock,digest({'resource_id':rid,'host_identity_digest':lock['host_identity_digest'],'context':context},_deadline=deadline)) if c['evidence_digest'] else None
    if c['status']!='passed' or c['resolved_file_sha256']!=tool or p is None or p['payload']['context']!=context or p['payload']['resolved_file_sha256']!=tool or tool not in p['tool_digests'] or not all(arg.startswith('/') for arg in iter_deadline(p['payload']['exact_argv'],deadline)):finding(rid,'context-proof-required',req)
   if selected[rid]['purpose']=='node':
    caps=[proof(r['sha256'],'node-capability',lock,subject) for r in iter_deadline(refs.values(),deadline)];caps=[p for p in iter_deadline(caps,deadline) if p and tool in p['tool_digests']]
    apps=[r for k,r in iter_deadline(actual.items(),deadline) if selected[k]['purpose']=='openclaw' and r['resolution_chain']]
    if len(apps)!=1 or not any(p['payload']['node_version']==item['version'] and _engines(item['version'],p['payload']['engines']) and p['payload']['package_sha256']==apps[0]['resolution_chain'][-1]['sha256'] and apps[0]['resolution_chain'][-1]['sha256'] in p['tool_digests'] for p in iter_deadline(caps,deadline)):finding(rid,'node-engines-sqlite-required',req)
 for rid in iter_deadline(selected,deadline):
  _deadline_check(deadline)
  s,t,v=left[rid],right[rid],vp[rid];req=selected[rid]['required']
  if selected[rid]['version_policy_id']!=v['policy_id']:raise SafeError('binding-mismatch')
  if s['version'] is None or t['version'] is None or s['version']!=v['source_release'] or t['version']!=v['target_release']:finding(rid,'version-unknown-or-drift',req);continue
  if not t['resolution_chain'] or t['resolution_chain'][-1]['sha256'] not in v['accepted_target_tool_digests']:finding(rid,'unselected-target-tool',req)
  if v['mode']=='exact':
   if s['version']!=t['version']:
    code='exact-version-required'
    if selected[rid]['purpose']=='openclaw':
     try:code='target-newer' if _version(t['version'])>_version(s['version']) else 'exact-source-required'
     except SafeError:code='version-unknown'
    finding(rid,code,req)
  else:
   p=proof(v['compatibility_evidence_digest'],'compatibility',target) if v['compatibility_evidence_digest'] else None
   expected={'source_release':s['version'],'target_release':t['version'],'source_architecture':source['architecture'],'target_architecture':target['architecture'],'source_tool_sha256':s['resolution_chain'][-1]['sha256'] if s['resolution_chain'] else '','target_tool_sha256':t['resolution_chain'][-1]['sha256'] if t['resolution_chain'] else ''}
   if selected[rid]['purpose']=='openclaw' and s['version']!=t['version'] or p is None or p['payload']!=expected:finding(rid,'compatibility-proof-required',req)
 if digest([r['resolution_chain'] for r in iter_deadline(target['resources'],deadline)],_deadline=deadline)!=policy['toolset_digest']:finding('environment','toolset-mismatch')
 for lock in iter_deadline((source,target),deadline):
  _deadline_check(deadline)
  external=_unique(lock['external_roots'],lambda r:r['root_id'],deadline=deadline)
  if set(external)!=set(lock['selection']['required_external_roots']):raise SafeError('external-set-mismatch')
  for rid,row in iter_deadline(external.items(),deadline):
   _deadline_check(deadline)
   p=proof(row['evidence_digest'],'external',lock)
   if row['available'] is not True or p is None or p['payload']!={'root_id':rid,'physical_root_digest':digest(row['physical_root'],_deadline=deadline),'link_vector_digest':row['link_vector_digest'],'available':True}:finding(rid,'external-proof-required')
  creds=_unique(lock['credentials'],lambda r:r['resource_id'],deadline=deadline);requirements=_unique(lock['selection']['credential_requirements'],lambda r:r['resource_id'],deadline=deadline)
  if set(creds)!=set(requirements):raise SafeError('credential-set-mismatch')
  for rid,req in iter_deadline(requirements.items(),deadline):
   _deadline_check(deadline)
   row=creds[rid];applicable=[p for p in iter_deadline(proofs.values(),deadline) if p['kind']=='reauth' and proof(digest(p,_deadline=deadline),'reauth',lock,req['reauth_subject_digest']) and p['payload']=={'resource_id':rid,'authorized':True,'account_subject_digest':req['reauth_subject_digest']}]
   if row['present'] is not True or row['owner'] is None or row['mode'] is None or row['mode']&0o077 or row['stat_identity_digest'] is None or not applicable:finding(rid,'reauthorization-required',req['required'])
 blockers=sorted({f['code'] for f in iter_deadline(findings,deadline) if f['required']})
 result={'schema':'trasporto-environment-comparison-v1','binding_refs':policy['binding_refs'],'source_digest':digest(source,_deadline=deadline),'target_digest':digest(target,_deadline=deadline),'policy_digest':digest(policy,_deadline=deadline),'resources_digest':digest([source['resources'],target['resources']],_deadline=deadline),'findings':findings,'blockers':blockers,'compatible':not blockers,'operational_ready':False,'activation':False,'activation_allowed':False,'writers_started':[]};validate('EnvironmentComparison',result,_deadline=deadline);return result


def _render_wrappers(selection,deadline=None):
 """Only literal fixed templates. Returned text is never executed or installed."""
 import hashlib
 from .integrity import safe_path,overlaps
 validate('WrapperSelection',selection,_deadline=deadline)
 for value in iter_deadline(selection.values(),deadline):
  if any(c in value for c in iter_deadline(('\x00','\n','\r'),deadline)) or str(safe_path(value,_deadline=deadline))!=value:raise SafeError('path-unsafe')
 if overlaps(selection['source_home'],selection['target_home'],_deadline=deadline):raise SafeError('path-unsafe')
 # Known source Home is an exclusion, never part of the target template.
 if any(selection['source_home'] in selection[k] for k in iter_deadline(('target_home','target_node','target_entry'),deadline)):raise SafeError('path-unsafe')
 def quote(v,shell):
  return "'"+(v.replace('\\','\\\\').replace("'","\\'") if shell=='fish' else v.replace("'","'\\''"))+"'"
 rows=[]
 for shell in iter_deadline(('fish','zsh'),deadline):
  home,node,entry=[quote(selection[k],shell) for k in iter_deadline(('target_home','target_node','target_entry'),deadline)]
  text=(f'function openclaw\n    set -lx OPENCLAW_HOME {home}\n    command {node} {entry} $argv\nend\n' if shell=='fish' else f'function openclaw() {{\n    local -x OPENCLAW_HOME={home}\n    command {node} {entry} "$@"\n}}\n')
  rows.append({'shell':shell,'content':text,'sha256':bytes_digest(text.encode(),_deadline=deadline)})
 return rows

def plan_environment_rebuild(comparison,*,machine_profile,policy):
 started=time.monotonic()
 try:budgets=(_budget_record(machine_profile,'budgets'),_budget_record(policy,'budgets'))
 except (KeyError,TypeError):raise SafeError('invalid-schema') from None
 deadline=_operation_deadline(started,(budgets[0],'total_seconds'),(budgets[1],'total_seconds'))
 from .relocation import _profile
 validate('EnvironmentComparison',comparison,_deadline=deadline);validate('EnvironmentPolicy',policy,_deadline=deadline);_profile(machine_profile,deadline=deadline);_work_bound([comparison,machine_profile,policy],policy['budgets'])
 refs=machine_profile['binding_refs'];selection=machine_profile['wrapper_selection'];wrappers=_render_wrappers(selection,deadline=deadline)
 if refs!=policy['binding_refs'] or comparison['binding_refs']!=refs or comparison['source_digest']!=policy['source_lock_digest'] or comparison['target_digest']!=policy['target_lock_digest'] or comparison['policy_digest']!=digest(policy,_deadline=deadline):raise SafeError('binding-mismatch')
 if not comparison['compatible'] or comparison['blockers'] or any(f['required'] and f['status']=='open' for f in iter_deadline(comparison['findings'],deadline)):raise SafeError('environment-blocked')
 policies=_unique(policy['version_policies'],lambda x:x['resource_id'],deadline=deadline);proofs=_unique(policy['evidence_inputs'],digest,deadline=deadline)
 if set(proofs)!=set(policy['accepted_evidence_digests']) or len(proofs)!=len(policy['accepted_evidence_digests']):raise SafeError('evidence-selection-mismatch')
 targethost=refs['binding']['target_identity_digest'];rootdigest=digest({'target_home':selection['target_home'],'final_roots':machine_profile['final_roots']},_deadline=deadline);targetproofs={};architectures=set();selectedpaths={}
 for rid,v in iter_deadline(policies.items(),deadline):
  subject=digest({'resource_id':rid,'host_identity_digest':targethost},_deadline=deadline);provenance=[p for p in iter_deadline(proofs.values(),deadline) if p['kind']=='provenance' and p['subject_digest']==subject]
  if len(provenance)!=1:raise SafeError('provenance-proof-required')
  p=provenance[0];validate('EnvironmentProof',p,_deadline=deadline)
  if p['binding_refs']!=refs or p['scope'] not in ('fixture','generated-real-tool') or p['payload']['resource_id']!=rid or p['source_release'] is None or not p['payload']['source_revision'] or not p['payload']['lock_digests'] or not set(v['accepted_target_tool_digests'])<=set(p['tool_digests']):raise SafeError('binding-mismatch')
  architectures.add(p['architecture']);targetproofs[rid]=p;paths=[]
  for context in iter_deadline(CONTEXTS,deadline):
   sub=digest({'resource_id':rid,'host_identity_digest':targethost,'context':context},_deadline=deadline);rows=[c for c in iter_deadline(proofs.values(),deadline) if c['kind']=='context' and c['subject_digest']==sub]
   if len(rows)!=1:raise SafeError('context-proof-required')
   c=rows[0];validate('EnvironmentProof',c,_deadline=deadline);payload=c['payload']
   if c['binding_refs']!=refs or c['architecture']!=p['architecture'] or c['scope'] not in ('fixture','generated-real-tool') or payload['context']!=context or payload['physical_root_digest']!=rootdigest or payload['resolved_file_sha256'] not in v['accepted_target_tool_digests'] or payload['resolved_file_sha256'] not in c['tool_digests']:raise SafeError('binding-mismatch')
   paths.append(payload['exact_argv'])
  selectedpaths[rid]=paths
 if len(architectures)!=1:raise SafeError('architecture-mismatch')
 # Node and package are selected by independent capability/contexts, not IDs.
 pairs=[]
 for rid,rows in iter_deadline(selectedpaths.items(),deadline):
  if not all(row==[selection['target_node']] for row in iter_deadline(rows,deadline)):continue
  subject=digest({'resource_id':rid,'host_identity_digest':targethost},_deadline=deadline)
  caps=[p for p in iter_deadline(proofs.values(),deadline) if p['kind']=='node-capability' and p['subject_digest']==subject and p['binding_refs']==refs and p['architecture'] in architectures and p['scope'] in ('fixture','generated-real-tool')]
  for cap in iter_deadline(caps,deadline):
   validate('EnvironmentProof',cap,_deadline=deadline)
   if not _engines(cap['payload']['node_version'],cap['payload']['engines']) or cap['payload']['node_version']!=policies[rid]['target_release']:continue
   for app,argvs in iter_deadline(selectedpaths.items(),deadline):
    if all(row==[selection['target_entry']] for row in iter_deadline(argvs,deadline)) and cap['payload']['package_sha256'] in policies[app]['accepted_target_tool_digests'] and cap['payload']['package_sha256'] in cap['tool_digests']:pairs.append((rid,app))
 if len(pairs)!=1:raise SafeError('wrapper-selection-unproven')
 actions=[];previous=[];arch=next(iter(architectures));rootid=machine_profile['final_roots'][0]['root_id']
 def action(kind,rid,version,source,locks,verification):
  nonlocal previous
  aid='action-'+str(len(actions));actions.append({'action_id':aid,'kind':kind,'resource_id':rid,'target_root_id':rootid,'desired_version':version,'desired_architecture':arch,'source_digest':source,'lock_digests':locks,'verification_requirement_digest':verification,'depends_on':previous});previous=[aid]
 for kind in iter_deadline(('preserve-reviewed-config','verify-shell-registration','plan-align-account-shell','plan-align-terminal-override'),deadline):action(kind,'environment',None,comparison['source_digest'],[],policy['toolset_digest'])
 for rid,v in iter_deadline(policies.items(),deadline):
  p=targetproofs[rid];action('native-rebuild',rid,v['target_release'],digest(p['payload'],_deadline=deadline),p['payload']['lock_digests'],digest(p,_deadline=deadline))
 action('render-target-wrapper','environment',None,digest(selection,_deadline=deadline),[],digest(wrappers,_deadline=deadline));action('restore-reviewed-function-config','environment',None,comparison['source_digest'],[],policy['toolset_digest']);action('reauthorize','environment',None,comparison['target_digest'],[],digest(policy['accepted_evidence_digests'],_deadline=deadline));action('verify-contexts','environment',None,comparison['target_digest'],[],rootdigest)
 out={'schema':'trasporto-environment-rebuild-plan-v1','binding_refs':json_copy(refs,_deadline=deadline),'comparison_digest':digest(comparison,_deadline=deadline),'machine_profile_digest':digest(machine_profile,_deadline=deadline),'wrapper_selection_digest':digest(selection,_deadline=deadline),'wrappers':wrappers,'actions':actions,'blockers':[],'executable':False,'activation':False,'writers_started':[]};validate('RebuildPlan',out,_deadline=deadline);return out
