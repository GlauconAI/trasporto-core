"""Generated fixture inputs, no source/live data and no field trust claims."""
import copy,hashlib,json,os
from pathlib import Path
from types import SimpleNamespace
from trasporto.integrity import canonical,digest
from trasporto.inventory import physical_identity
from capture_fixtures import inputs,execution

def relocation_fixture(root,root_count=2):
 root=Path(root).resolve();p,inv,caps,cp=inputs(root);ctx,store=execution(root,inv,cp);sources=[];finals=[];documents=[];rules=[];protected=[]
 for i in range(root_count):
  rid='root'+str(i);src=root/('source-'+str(i));src.mkdir(mode=0o700);final=root/('final-'+str(i));content={'identity':{'agent':'stable-agent','telegram':'stable-channel'},'paths':{'workspace':str(src/'space 雪')},'other':'unchanged'};raw=canonical(content)+b'\n';(src/'config.json').write_bytes(raw);(src/'config.json').chmod(0o600);(src/'memory.txt').write_bytes(b'historical '+str(src).encode());(src/'memory.txt').chmod(0o640)
  def physical(path):return {'root_id':rid,'path':str(path),'host_identity_digest':cp['binding']['source_identity_digest'] if path==src else cp['binding']['target_identity_digest'],'filesystem_id':digest({'device':root.stat().st_dev}),'parent_identity_digest':physical_identity(path.parent),'expected_identity_digest':physical_identity(path) if path.exists() else None}
  sources.append(physical(src));finals.append(physical(final));docid='config'+str(i);documents.append({'document_id':docid,'root_id':rid,'relative_path':'config.json','kind':'current-config-json','bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'content':content});rules.append({'rule_id':'rule'+str(i),'document_id':docid,'pointer':'/paths/workspace','source_root_id':rid,'target_root_id':rid,'before_document_sha256':hashlib.sha256(raw).hexdigest(),'before_value_sha256':digest(content['paths']['workspace']),'after_kind':'physical-root-path'});protected.append({'root_id':rid,'relative_path':'memory.txt','sha256':hashlib.sha256((src/'memory.txt').read_bytes()).hexdigest(),'kind':'memory'})
 b=cp['binding'];refs={'binding':b,'packet_digest':b['packet']['sha256'],'capture_set_digest':digest('independently-selected-unit-capture'),'checkpoint_digest':b['checkpoint_digest'],'freeze_policy_digest':b['freeze']['policy_digest'],'freeze_watermark_digest':digest(b['freeze']['watermark'])};budget=dict(max_document_bytes=1024**2,max_depth=32,max_items=10000,max_path_bytes=4096,max_total_input_bytes=8*1024**2,max_output_bytes=8*1024**2,max_scratch_bytes=256*1024**2,max_memory_bytes=256*1024**2,max_log_bytes=1024**2,total_seconds=60,command_seconds=10,max_clock_skew_seconds=30,freshness_seconds=3600)
 profile={'wrapper_selection':{'source_home':str(root/'source-home'),'target_home':str(root/'target-home'),'target_node':str(root/'selected-arm64/node'),'target_entry':str(root/'selected-arm64/openclaw')},'schema':'trasporto-machine-profile-v1','binding_refs':refs,'source_roots':sources,'final_roots':finals,'protected_entries':protected,'stable_identity_fields':[{'document_id':d['document_id'],'pointer':'/identity/agent','before_value_sha256':digest('stable-agent')} for d in documents],'preserved_paths':[],'critical_documents':[d['document_id'] for d in documents],'budgets':budget,'expires_at':cp['expires_at']}
 return SimpleNamespace(root=root,documents=documents,rules=rules,machine_profile=profile,context=ctx,store=store,capture_policy=cp)

def restored_relocation_fixture(root,root_count=1,quarantine=False,unresolved=False,external_links=False,*,total_seconds=60):
 """Actual public S05 restore, unit cipher/provider isolated (not native proof)."""
 from unittest.mock import patch
 import restore_unit_fixtures as uf
 from trasporto import restore
 old=uf.inputs
 def config_inputs(path):
  p,i,c,cp=old(path);value={'identity':{'agent':'stable-agent'},'workspace':str(Path(path)/'source-state'/'work')};(Path(path)/'source-state/note.txt').write_bytes(canonical(value)+b'\n');return p,i,c,cp
 if root_count==1 and not quarantine and not external_links and total_seconds==60:
  from s06_authority_fixtures import execution as s06_execution
  with patch.object(uf,'inputs',side_effect=config_inputs),patch.object(uf,'execution',side_effect=s06_execution):f=uf.fixture_at(root)
 else:
  import s06_unit_restore_fixtures
  f=s06_unit_restore_fixtures.fixture_at(root,root_count,quarantine=quarantine,unresolved=unresolved,external_links=external_links,total_seconds=total_seconds)
 with patch.object(restore,'unseal_file',side_effect=uf.fake_unseal):result=restore.restore_layers(f['plan'],trusted_plan_digest=digest(f['plan']),backends=f['backends'])
 base=Path(root);oldroot=base/'source-state';final=base/'final-state';raw=(base/'restored/state/note.txt').read_bytes();value=json.loads(raw);binding=f['plan']['binding'];fs=digest({'device':base.stat().st_dev})
 def physical(path,host):return {'root_id':'state','path':str(path),'host_identity_digest':host,'filesystem_id':fs,'parent_identity_digest':physical_identity(path.parent),'expected_identity_digest':physical_identity(path) if path.exists() else None}
 refs={'binding':binding,'packet_digest':binding['packet']['sha256'],'capture_set_digest':f['policy']['trusted_capture_set_sha256'],'checkpoint_digest':binding['checkpoint_digest'],'freeze_policy_digest':binding['freeze']['policy_digest'],'freeze_watermark_digest':digest(binding['freeze']['watermark'])}
 budget=dict(max_document_bytes=1024**2,max_depth=32,max_items=10000,max_path_bytes=4096,max_total_input_bytes=8*1024**2,max_output_bytes=8*1024**2,max_scratch_bytes=256*1024**2,max_memory_bytes=256*1024**2,max_log_bytes=1024**2,total_seconds=total_seconds,command_seconds=10,max_clock_skew_seconds=30,freshness_seconds=3600)
 profile={'wrapper_selection':{'source_home':str(base/'source-home'),'target_home':str(base/'target-home'),'target_node':str(base/'selected-arm64/node'),'target_entry':str(base/'selected-arm64/openclaw')},'schema':'trasporto-machine-profile-v1','binding_refs':refs,'source_roots':[physical(oldroot,binding['source_identity_digest'])],'final_roots':[physical(final,binding['target_identity_digest'])],'protected_entries':[],'stable_identity_fields':[{'document_id':'config','pointer':'/identity/agent','before_value_sha256':digest('stable-agent')}],'preserved_paths':[],'critical_documents':['config'],'budgets':budget,'expires_at':f['policy']['expires_at']}
 documents=[{'document_id':'config','root_id':'state','relative_path':'note.txt','kind':'current-config-json','bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'content':value}];rules=[{'rule_id':'workspace','document_id':'config','pointer':'/workspace','source_root_id':'state','target_root_id':'state','before_document_sha256':documents[0]['sha256'],'before_value_sha256':digest(value['workspace']),'after_kind':'physical-root-path'}]
 # Both fixture producers own their generated source, but use distinct agent IDs.
 # Bind the relocation expectation to that source, never to restored output.
 source_value=json.loads((oldroot/'note.txt').read_bytes())
 profile['stable_identity_fields'][0]['before_value_sha256']=digest(source_value['identity']['agent'])
 if root_count>1 or quarantine or external_links:
  profile['source_roots']=[];profile['final_roots']=[];profile['stable_identity_fields']=[];profile['critical_documents']=[];profile['protected_entries']=[];documents=[];rules=[]
  for sr in f['plan']['inputs']['inventory']['roots']:
   rid=sr['id'];src=Path(sr['source_path']);dst=base/('final-'+rid);source_physical=physical(src,binding['source_identity_digest']);target_physical=physical(dst,binding['target_identity_digest']);source_physical['root_id']=rid;target_physical['root_id']=rid;profile['source_roots'].append(source_physical);profile['final_roots'].append(target_physical)
   if rid=='links':continue
   raw=(base/'restored'/rid/'note.txt').read_bytes();value=json.loads(raw);did='config-'+rid;documents.append({'document_id':did,'root_id':rid,'relative_path':'note.txt','kind':'current-config-json','bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'content':value});rules.append({'rule_id':'workspace-'+rid,'document_id':did,'pointer':'/workspace','source_root_id':rid,'target_root_id':rid,'before_document_sha256':hashlib.sha256(raw).hexdigest(),'before_value_sha256':digest(value['workspace']),'after_kind':'physical-root-path'});profile['stable_identity_fields'].append({'document_id':did,'pointer':'/identity/agent','before_value_sha256':digest(value['identity']['agent'])});profile['critical_documents'].append(did);profile['protected_entries'].append({'root_id':rid,'relative_path':'memory.txt','sha256':hashlib.sha256((src/'memory.txt').read_bytes()).hexdigest(),'kind':'memory'})
 files=[]
 for name,data in [('selected-plan.json',f['plan']),('selected-result.json',result)]:
  p=base/name;p.write_bytes(canonical(data)+b'\n');files.append({'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
 for file in (base/'restored').rglob('*'):
  if file.is_symlink() or file.is_file():files.append({'path':str(file),'sha256':hashlib.sha256(os.readlink(file).encode() if file.is_symlink() else file.read_bytes()).hexdigest()})
 sandbox=base/'derived-area';sandbox.mkdir(mode=0o700)
 return SimpleNamespace(root=base,documents=documents,rules=rules,machine_profile=profile,context=f['context'],store=f['store'],capture_policy=f['backends']['execution_context'].capture_policy,restore_plan=f['plan'],restore_result=result,trusted_files=files,sandbox=sandbox,output=sandbox/'derived',original=f)

def environment_fixture(f):
 from datetime import datetime,timezone,timedelta
 from trasporto.environment import CONTEXTS
 refs=f.machine_profile['binding_refs'];now=f.capture_policy['now'];expires=f.capture_policy['expires_at'];proofs=[];resources=[]
 kinds=[('node','runtime','node'),('openclaw','runtime','openclaw'),('tool','tool','tool'),('plugin','plugin','plugin'),('skill','skill','skill'),('lock','lock','lock'),('script','user-script','script'),('shell','shell-config','shell'),('editor','editor-config','editor'),('app','app','app'),('model','model','model')]
 selection={'schema':'trasporto-selection-v1','resources':[{'resource_id':rid,'kind':kind,'required':True,'purpose':purpose,'version_policy_id':rid} for rid,kind,purpose in kinds],'contexts':list(CONTEXTS),'required_external_roots':[],'credential_requirements':[]}
 def proof(kind,payload,host,arch,subject,tools=()):
  v={'schema':'trasporto-environment-proof-v1','kind':kind,'binding_refs':refs,'subject_digest':subject,'tool_digests':list(tools),'architecture':arch,'source_release':'2026.10.9','target_release':'2026.10.9','observed_at':now,'expires_at':expires,'scope':'fixture','payload':payload};proofs.append(v);return {'sha256':digest(v),'producer_id':'fixture-probe','subject_digest':subject,'observed_at':now,'expires_at':expires,'scope':'fixture'}
 def selected_tool(rid,arch):
  path=f.root/('selected-'+arch)/rid;path.parent.mkdir(mode=0o700,exist_ok=True)
  if not path.exists():path.write_bytes(canonical({'generated-fixture-resource':rid,'architecture':arch}));path.chmod(0o700 if rid in ('node','openclaw') else 0o600)
  return path,hashlib.sha256(path.read_bytes()).hexdigest()
 def lock(host,arch):
  observations=[]
  for rid,kind,purpose in kinds:
   toolpath,tool=selected_tool(rid,arch);path=str(toolpath);build=digest({'build':rid,'arch':arch});locks=[digest({'lock':rid})];subject=digest({'resource_id':rid,'host_identity_digest':host});refsout=[proof('provenance',{'resource_id':rid,'install_source':'pinned-generated-source','source_revision':'revision-1','build_manifest_digest':build,'toolchain_digest':digest(arch),'lock_digests':locks},host,arch,subject,[tool])];contexts=[]
   for context in CONTEXTS:
    p=proof('context',{'context':context,'resolved_file_sha256':tool,'exact_argv':[path],'wrapper_sha256':None,'physical_root_digest':digest({'target_home':f.machine_profile['wrapper_selection']['target_home'],'final_roots':f.machine_profile['final_roots']})},host,arch,digest({'resource_id':rid,'host_identity_digest':host,'context':context}),[tool]);refsout.append(p);contexts.append({'context':context,'status':'passed','resolved_file_sha256':tool,'evidence_digest':p['sha256']})
   if rid=='node':refsout.append(proof('node-capability',{'node_version':'26.12.1','engines':'>=22.16.0','sqlite_builtin':True,'package_sha256':selected_tool('openclaw',arch)[1],'capability_receipt_sha256':digest('generated-node-sqlite')},host,arch,subject,[tool,selected_tool('openclaw',arch)[1]]))
   observations.append({'resource_id':rid,'status':'passed','version':'26.12.1' if rid=='node' else '2026.10.9' if rid=='openclaw' else '1.0.0','architecture':arch,'resolution_chain':[{'path':path,'kind':'file','sha256':tool,'architecture':arch}],'install_source':'pinned-generated-source','source_revision':'revision-1','build_manifest_digest':build,'toolchain_digest':digest(arch),'lock_digests':locks,'capability_evidence':refsout,'context_results':contexts})
  shellitem={'version':'4.0.0','executable_digest':digest(arch),'plugin_sources':[{'id':'fixture-plugin','source':'pinned-generated-source','revision':'revision-1','content_digest':digest('plugin')}],'functions_digest':digest('functions'),'aliases_digest':digest('aliases'),'completions_digest':digest('completions'),'reviewed_config_digest':digest('reviewed'),'wrapper_digest':digest(arch),'login_evidence_digest':digest('login-fixture')}
  return {'schema':'trasporto-environment-lock-v1','binding_refs':refs,'selection':selection,'host_identity_digest':host,'platform':'fixture-posix','architecture':arch,'observed_at':now,'expires_at':expires,'resources':observations,'shell':{'account_default_shell':str(f.root/'selected-fish'),'registered_shells_digest':digest('registered'),'terminal_profile_digest':digest('terminal'),'terminal_override_kind':'none','terminal_override_shell':None,'fish':copy.deepcopy(shellitem),'zsh':copy.deepcopy(shellitem)},'external_roots':[],'credentials':[],'evidence_scope':'fixture'}
 source=lock(refs['binding']['source_identity_digest'],'x86_64');target=lock(refs['binding']['target_identity_digest'],'arm64')
 policy={'schema':'trasporto-environment-policy-v1','binding_refs':refs,'source_lock_digest':digest(source),'target_lock_digest':digest(target),'version_policies':[{'policy_id':r['resource_id'],'resource_id':r['resource_id'],'mode':'exact','source_release':next(x['version'] for x in source['resources'] if x['resource_id']==r['resource_id']),'target_release':r['version'],'accepted_target_tool_digests':[r['resolution_chain'][-1]['sha256']],'compatibility_evidence_digest':None} for r in target['resources']],'toolset_digest':digest([r['resolution_chain'] for r in target['resources']]),'capability_policy_digest':digest('selected-node-capability-policy'),'required_contexts':list(CONTEXTS),'accepted_evidence_digests':[digest(p) for p in proofs],'evidence_inputs':proofs,'forbidden_roots_digest':digest(f.capture_policy['forbidden_roots']),'budgets':f.machine_profile['budgets'],'expires_at':expires}
 return SimpleNamespace(source=source,target=target,policy=policy,selection=selection,proofs=proofs)

def materialization_fixture(root,root_count=1,old_roots=False,quarantine=False,unresolved=False,split_parents=False,external_links=False,*,total_seconds=60):
 """Actual S05 unit-cipher restore and S06 relocated bytes, never PASS summaries."""
 from trasporto import relocation,environment,restore
 from operator_fixtures import case
 f=restored_relocation_fixture(root,root_count=root_count,quarantine=quarantine,unresolved=unresolved,external_links=external_links,total_seconds=total_seconds)
 return materialization_from_restored(f,root_count=len(f.machine_profile['final_roots']),old_roots=old_roots,split_parents=split_parents)

def materialization_from_restored(f,root_count=1,old_roots=False,split_parents=False):
 from trasporto import relocation,environment,restore
 if split_parents:
  for target in f.machine_profile['final_roots']:
   parent=f.root/('formal-parent-'+target['root_id']);parent.mkdir(mode=0o700);target.update(path=str(parent/'runtime'),parent_identity_digest=physical_identity(parent))
 if old_roots:
  for target in f.machine_profile['final_roots']:
   path=Path(target['path']);path.mkdir(mode=0o750);(path/'unique-memory.txt').write_bytes(b'old unique ' + target['root_id'].encode());(path/'unique-memory.txt').chmod(0o640);(path/'old-empty').mkdir(mode=0o750);(path/'old-empty').chmod(0o750);(path/'old-link').symlink_to('unique-memory.txt');target['expected_identity_digest']=physical_identity(path)
 p=relocation.plan_relocation(f.documents,f.rules,machine_profile=f.machine_profile);staging=relocation.RelocationStaging(sandbox=f.sandbox,output_root=f.output,restore_plan=f.restore_plan,restore_result=f.restore_result,trusted_files=f.trusted_files,capture_context=f.context,capture_policy=f.capture_policy,git_backend=getattr(f,'git',None))
 receipt=relocation.apply_relocation(p,expected_inputs={'documents':f.documents,'rules':f.rules,'machine_profile':f.machine_profile,'trusted_plan_digest':digest(p)},staging=staging);x=getattr(f,'selected_environment',None) or environment_fixture(f);probe=environment.EnvironmentProbe(reader=lambda selection:copy.deepcopy(x.target),selected_raw_digests=[digest(x.target)],capture_context=f.context,capture_policy=f.capture_policy,host_identity_digest=x.target['host_identity_digest'],scope='fixture');captured_target=environment.capture_environment(x.selection,probe=probe,binding=f.machine_profile['binding_refs'],policy=x.policy);comparison=environment.compare_environment(x.source,captured_target,policy=x.policy);f.rebuild_plan=environment.plan_environment_rebuild(comparison,machine_profile=f.machine_profile,policy=x.policy);from s06_authority_fixtures import guard_subject
 guard=guard_subject(f)
 manifest=f.restore_plan['inputs']['manifest'];docs=[manifest[k] for k in ['capture_set','source_supplement','native_generation','coverage']]+manifest['layers']+manifest['native_verifications'];restored={'restore_documents':{'plan':f.restore_plan,'result':f.restore_result,'coverage':manifest['coverage']['document'],'files':docs},'trusted_restore_file_hashes':f.trusted_files,'content_manifest':[entry for layer in manifest['layers'] for entry in layer['document']['entries']],'relocation_receipt':receipt,'environment_comparison':comparison,'expected_guard':guard,'projection_proof_refs':[{'file':file,'document':json.loads((f.root/'restored'/file['path']).read_text())} for file in f.restore_result['receipt']['projection_receipts']]};final=copy.deepcopy(f.machine_profile['final_roots'][0]);source=copy.deepcopy(final);source.update(path=str(f.output/'state'),parent_identity_digest=physical_identity(f.output),expected_identity_digest=physical_identity(f.output/'state'));publication={'root_id':'state','source_staging_root':source,'final_root':final,'quarantine_root':None,'old_inventory_digest':None,'retain_entries_digest':None,'expected_old_identity_digest':None,'expected_staging_identity_digest':physical_identity(f.output/'state')};roots=[publication];inventory=[]
 if root_count>1 or old_roots:
  roots=[]
  import time
  for target in f.machine_profile['final_roots']:
   rid=target['root_id'];source=copy.deepcopy(target);source.update(path=str(f.output/rid),parent_identity_digest=physical_identity(f.output),expected_identity_digest=physical_identity(f.output/rid));q=None;old=None;retain=None
   if old_roots:
    entries=relocation._tree_snapshot(Path(target['path']),f.machine_profile['budgets'],time.monotonic()+60)['entries'];inventory.append({'root_id':rid,'entries':entries,'retain_entries':copy.deepcopy(entries)});q=copy.deepcopy(target);q.update(path=str(f.root/('quarantine-'+rid)),parent_identity_digest=physical_identity(f.root),filesystem_id=digest({'device':f.root.stat().st_dev}),expected_identity_digest=None);old=digest(entries);retain=old
   roots.append({'root_id':rid,'source_staging_root':source,'final_root':target,'quarantine_root':q,'old_inventory_digest':old,'retain_entries_digest':retain,'expected_old_identity_digest':target['expected_identity_digest'],'expected_staging_identity_digest':source['expected_identity_digest']})
 fs=final['filesystem_id'];peak=restore.compute_peak_space(f.restore_plan['inputs']['policy']['space_stages'],deployment_lower_bound_bytes=f.restore_plan['inputs']['policy']['deployment_lower_bound_bytes'])['per_filesystem'][0]['peak_bytes'];budget=copy.deepcopy(f.machine_profile['budgets']);policy={'schema':'trasporto-materialization-policy-v1','binding_refs':f.machine_profile['binding_refs'],'accepted_restore_digests':[digest(v) for v in [f.restore_plan,f.restore_result,restored['restore_documents']['coverage'],docs]],'accepted_relocation_digest':digest(receipt),'accepted_environment_digest':digest(comparison),'final_roots_digest':digest(roots),'inventory_digest':digest(inventory),'guard_subject_digest':digest(guard),'quarantine_scope_digest':digest([{'root_id':r['root_id'],'quarantine_path':r['quarantine_root']['path']} for r in roots if r['quarantine_root']]),'retained_unique_data_digest':digest([{'root_id':i['root_id'],'entries':i['retain_entries']} for i in inventory]),'deployment_floor_policy_digest':f.restore_plan['inputs']['policy']['deployment_floor_policy_digest'],'per_filesystem_peak':[{'filesystem_identity_digest':fs,'accepted_s05_peak':peak,'accepted_floor':f.restore_plan['inputs']['policy']['deployment_lower_bound_bytes'],'relocation':budget['max_output_bytes'],'retained_unique':sum(e['bytes'] for i in inventory for e in i['retain_entries']),'final_copy':budget['max_output_bytes'],'verify_scratch':budget['max_scratch_bytes'],'metadata':1024**2,'reserve':1024**2,'observed_free_bytes':40*1024**3,'copy_mode':'verified-copy'}],'forbidden_roots':f.capture_policy['forbidden_roots'],'budgets':budget,'expires_at':f.capture_policy['expires_at']}
 f.external_target_observations=selected_external_observations(f);f.relocation_plan=p;f.relocation_receipt=receipt;f.environment=x;f.comparison=comparison;f.restored=restored;f.publications=roots;f.old_inventory=inventory;f.materialization_policy=policy;return f

def materialization_controls(f):
 """Independently constructed fixture observations; no signed/runtime grant reuse."""
 from trasporto import materialize
 from authority_store_fixtures import requirements,evidence,binding as authority_binding,seal
 cp=f.store.read_current();bound=authority_binding(cp['registry']);req=requirements(['target-writers']);now=f.context.clock();expires=f.capture_policy['expires_at'];raw={'binding':bound,'source_classes':{k:int(k=='process') for k in req['writer_classes']},'target_classes':{k:0 for k in req['writer_classes']},'observed_at':now,'expires_at':expires};records=[evidence(k,bound,now=__import__('datetime').datetime.fromisoformat(now)) for k in ['target-writers']]
 for r in records:r.update(raw_result_digest=digest(raw),observed_from=now,observed_until=now);seal(r,'evidence_digest')
 plan=materialize.plan_materialization(f.restored,f.publications,inventory=f.old_inventory,policy=f.materialization_policy);grant={'schema':'trasporto-fixture-publication-grant-v1','binding_refs':f.machine_profile['binding_refs'],'plan_digest':digest(plan),'host_identity_digest':f.context.binding['target_identity_digest'],'root_scopes':[{'root_id':r['root_id'],'final_path':r['final_root']['path'],'quarantine_path':None if r['quarantine_root'] is None else r['quarantine_root']['path'],'actions':['publish'] if r['quarantine_root'] is None else ['publish','quarantine','retain']} for r in f.publications],'retained_unique_data_digest':f.materialization_policy['retained_unique_data_digest'],'issued_at':now,'expires_at':expires,'evidence_scope':'fixture'}
 e={'schema':'trasporto-materialization-evidence-v1','binding_refs':f.machine_profile['binding_refs'],'current_checkpoint':cp['checkpoint'],'zero_writer_evidence':{'requirements':req,'binding':bound,'records':records},'physical_root_observations':[{'root_id':r['root_id'],'path':r['final_root']['path'],'identity_digest':r['final_root']['expected_identity_digest'],'parent_identity_digest':r['final_root']['parent_identity_digest'],'filesystem_id':r['final_root']['filesystem_id'],'host_identity_digest':r['final_root']['host_identity_digest']} for r in f.publications],'free_space_observations':[{'filesystem_identity_digest':r['filesystem_identity_digest'],'free_bytes':r['observed_free_bytes'],'observed_at':now} for r in f.materialization_policy['per_filesystem_peak']],'environment_evidence':[f.environment.target],'target_proof_inputs':{'projections':[],'verifications':[],'proofs':[],'generation_join':{'capture_generation_id':f.context.binding['generation_id'],'authority_target_generation':bound['target_generation'],'capture_set_sha256':f.machine_profile['binding_refs']['capture_set_digest']}},'selected_digests':[digest(raw),digest(f.restored),digest(f.environment.target)]};return SimpleNamespace(plan=plan,grant=grant,evidence=e,writer_raw=raw,requirements=req)

def materialization_backend(f,c,*,fault=None,writer_reader=None):
 from trasporto import materialize,environment
 probe=environment.EnvironmentProbe(reader=lambda selection:f.environment.target,selected_raw_digests=[digest(f.environment.target)],capture_context=f.context,capture_policy=f.capture_policy,host_identity_digest=f.environment.target['host_identity_digest'],scope='fixture')
 return materialize.FixtureBackend(sandbox=f.root,journal_root=f.root/'materialization-journal',capture_context=f.context,capture_policy=f.capture_policy,restore_plan=f.restore_plan,restore_result=f.restore_result,trusted_files=f.trusted_files,relocation_plan=f.relocation_plan,relocation_receipt=f.relocation_receipt,environment_source=f.environment.source,environment_policy=f.environment.policy,environment_probe=probe,guard_inputs=f.restored['expected_guard'],target_identity_reader=lambda:__import__('s06_authority_fixtures').fixture_identity(f.root),guard_reader=lambda:copy.deepcopy(f.restored['expected_guard']),writer_requirements=c.requirements,writer_observer=writer_reader or (lambda:copy.deepcopy(c.writer_raw)),selected_writer_digest=digest(c.writer_raw),publication_grant=c.grant,selected_floor={r['filesystem_identity_digest']:r['accepted_floor'] for r in f.materialization_policy['per_filesystem_peak']},quarantine_backend=f.original['backends'].get('trasporto-quarantine-sqlite-v1'),git_backend=getattr(f,'git',None),fault=fault,external_target_observations=f.external_target_observations)


def selected_external_observations(f):
 """Independent explicit fixture target selection, never inferred from Home."""
 import stat
 targets=sorted({e['link_target'] for l in f.restore_plan['inputs']['manifest']['layers'] if l['document']['kind']=='external-links' for e in l['document']['entries'] if e['kind']=='symlink' and e['link_target'].startswith('/')});out=[]
 for name in targets:
  path=Path(name);assert f.root in path.parents;entries=[];identities={}
  def walk(p,rel):
   st=p.lstat();mode=stat.S_IMODE(st.st_mode);identities[rel]=[st.st_dev,st.st_ino,st.st_uid,stat.S_IFMT(st.st_mode),None if stat.S_ISDIR(st.st_mode) else st.st_nlink];record={'path':rel,'mode':mode}
   if stat.S_ISDIR(st.st_mode):
    record.update(kind='directory',bytes=0,sha256=None,link_target=None);entries.append(record)
    for child in sorted(p.iterdir()):walk(child,child.name if not rel else rel+'/'+child.name)
   elif stat.S_ISREG(st.st_mode):
    data=p.read_bytes();record.update(kind='file',bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),link_target=None);entries.append(record)
   elif stat.S_ISLNK(st.st_mode):
    text=os.readlink(p);record.update(kind='symlink',bytes=len(text.encode()),sha256=hashlib.sha256(text.encode()).hexdigest(),link_target=text);entries.append(record)
   else:raise AssertionError('unknown generated fixture target kind')
  walk(path,'');out.append({'path':str(path),'physical_identity_digest':physical_identity(path),'parent_identity_digest':physical_identity(path.parent),'content_digest':digest(entries),'identity_vector_digest':digest(identities)})
 return out
