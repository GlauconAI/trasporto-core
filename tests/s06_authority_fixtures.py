"""Generated S06 authority subject with an explicit selected physical fixture identity."""
import copy,hashlib,os
from pathlib import Path
from trasporto.integrity import canonical,digest

def fixture_identity(root):
 root=Path(root).resolve();home=root/'target-home'
 from trasporto.inventory import physical_identity
 v={'schema':'trasporto-darwin-identity-v1','platform_uuid_digest':physical_identity(root),'home_digest':physical_identity(home),'system_paths_digest':digest('generated-s06-paths')};v['identity_digest']=digest(v);return v

def execution(root,inv,policy,*,target_node=None,target_entry=None,target_sha=None):
 from authority_store_fixtures import propose,initial_state,operation
 from trasporto.authority_store import AuthorityStore
 from trasporto.capture import CaptureExecutionContext
 root=Path(root).resolve();(root/'target-home').mkdir(mode=0o700,exist_ok=True)
 if target_node is None:
  for rid in ('node','openclaw'):
   p=root/'selected-arm64'/rid;p.parent.mkdir(mode=0o700,exist_ok=True);p.write_bytes(canonical({'generated-fixture-resource':rid,'architecture':'arm64'}));p.chmod(0o700)
  target_node=root/'selected-arm64/node';target_entry=root/'selected-arm64/openclaw'
 target_node=str(target_node);target_entry=str(target_entry);target_sha=target_sha or hashlib.sha256(Path(target_node).read_bytes()).hexdigest();argv=[target_node,target_entry,'gateway','--port','18789'];op=operation();op.update(host_identity_digest=fixture_identity(root)['identity_digest'],executable=target_node,executable_digest=target_sha,argv_digest=digest(argv));reg=None;steps=[]
 for action in [{'schema':2,'kind':'genesis','registry_id':'registry-1','initial_state':initial_state()},{'schema':2,'kind':'freeze','operation':op}]:
  proposal=propose(reg,action);steps.append(proposal);reg=proposal['registry']
 parent=root/'authority';parent.mkdir(mode=0o700);store=AuthorityStore(parent/'store',allowed_parent=parent,protected_roots=[root/'source-state']);store.initialize(steps[0],operation_token='genesis');current=store.read_current();store.commit(steps[1],expected_head=current['head'],operation_token='freeze');current=store.read_current();binding=inv['binding'];binding.update(checkpoint_digest=digest(current['checkpoint']),epoch=current['checkpoint']['epoch'],operation_id=op['id'],approved_plan_digest=op['plan_digest'],source_identity_digest=op['source_identity_digest'],target_identity_digest=op['host_identity_digest']);observer=lambda expected,phase:{'binding':copy.deepcopy(expected),'observed':{'start':policy['now'],'end':policy['now']},'provenance_digest':expected['freeze']['provenance_digest']};ctx=CaptureExecutionContext(expected_binding=binding,trusted_checkpoint=current['checkpoint'],expected_head=current['head'],current_reader=store.read_current,freeze_observer=observer,clock=lambda:policy['now'],receipt_root=root,namespace_guard=lambda *args:None);return ctx,store

def guard_subject(f):
 from operator_fixtures import case
 from trasporto import __version__
 g=case()['inputs'];current=f.store.read_current();cp=current['checkpoint'];op=current['registry']['events'][-1]['state']['operation'];s=f.machine_profile['wrapper_selection'];argv=[s['target_node'],s['target_entry'],'gateway','--port','18789'];
 for item in g['tools']:
  if item['id'] in ('guard','python'):
   path=f.root/('selected-'+item['id']);path.write_bytes(canonical({'generated-inert-tool':item['id']}));path.chmod(0o700);item.update(path=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest())
 g['expected_checkpoint']=copy.deepcopy(cp);g['identity']=fixture_identity(f.root);g['launch_request'].update(registry_id=cp['registry_id'],operation=op['id'],generation=op['target_generation'],plan_digest=op['plan_digest'],host=op['target'],host_identity_digest=op['host_identity_digest'],executable=op['executable'],executable_digest=op['executable_digest'],command_kind=op['command_kind'],argv=argv);g['launch_request']['gate'].update(registry_id=cp['registry_id'],epoch=cp['epoch'],operation=op['id'],generation=op['target_generation'],phase=current['registry']['events'][-1]['state']['phase']);g['service']['program_arguments']=[g['tools'][0]['path'],*argv];g['service']['working_directory']=s['target_home'];g['tools'][1].update(path=s['target_node'],sha256=hashlib.sha256(Path(s['target_node']).read_bytes()).hexdigest());g['tools'][2].update(path=s['target_entry'],sha256=hashlib.sha256(Path(s['target_entry']).read_bytes()).hexdigest());g['package']['version']=__version__;g['package']['artifact_sha256']=os.environ.get('TRASPORTO_TEST_WHEEL_SHA256',digest('source-generated-guard-package'));return g
