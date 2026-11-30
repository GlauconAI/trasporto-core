import copy,hashlib,tempfile,unittest
from pathlib import Path
from trasporto.integrity import SafeError,canonical,digest
from trasporto import relocation as r
from s06_fixtures import relocation_fixture
class RelocationPlan(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.f=relocation_fixture(Path(self.tmp.name))
 def plan(self):return r.plan_relocation(self.f.documents,self.f.rules,machine_profile=self.f.machine_profile)
 def sync(self):
  for d in self.f.documents:
   raw=canonical(d['content'])+b'\n';d.update(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
   for rule in self.f.rules:
    if rule['document_id']==d['document_id']:rule['before_document_sha256']=d['sha256']
 def test_root_and_suffix_component_mapping(self):
  before=copy.deepcopy(self.f.documents);v=self.plan();self.assertEqual(v['blockers'],[]);self.assertEqual(len(v['changes']),2);self.assertEqual(v['changes'][0]['after_value'],self.f.machine_profile['final_roots'][0]['path']+'/space 雪');self.assertEqual(before,self.f.documents)
 def test_multiple_same_document_rules_share_before_bytes(self):
  d=self.f.documents[0];d['content']['second']=d['content']['paths']['workspace'];self.f.rules.append(dict(self.f.rules[0],rule_id='second',pointer='/second'));self.sync();v=self.plan();self.assertEqual(len(v['changes']),3)
 def test_pointer_escaping_unicode_spaces(self):
  d=self.f.documents[0];d['content']['a/b~雪']=d['content']['paths'].pop('workspace');self.f.rules[0]['pointer']='/a~1b~0雪';self.sync();self.assertEqual(len(self.plan()['changes']),2)
 def test_missing_array_append_root_pointer_refuse(self):
  for pointer in ['/missing','/array/-','','/paths/~9bad']:
   old=self.f.rules[0]['pointer'];self.f.rules[0]['pointer']=pointer
   with self.subTest(pointer=pointer),self.assertRaises(SafeError):self.plan()
   self.f.rules[0]['pointer']=old
 def test_duplicate_overlapping_pointer_refuse(self):
  self.f.rules.append(dict(self.f.rules[0],rule_id='duplicate'))
  with self.assertRaises(SafeError):self.plan()
 def test_unknown_critical_absolute_path_refuse(self):
  self.f.documents[0]['content']['unselected']='/fixture/unknown';self.sync()
  with self.assertRaises(SafeError):self.plan()
 def test_document_and_value_cas_refuse(self):
  for k in ['before_document_sha256','before_value_sha256']:
   old=self.f.rules[0][k];self.f.rules[0][k]='0'*64
   with self.subTest(key=k),self.assertRaises(SafeError):self.plan()
   self.f.rules[0][k]=old
 def test_staging_as_final_root_refuse(self):
  self.f.machine_profile['final_roots'][0]['path']=self.f.machine_profile['source_roots'][0]['path']
  with self.assertRaises(SafeError):self.plan()
 def test_stable_identity_and_history_rule_refuse(self):
  self.f.machine_profile['stable_identity_fields'].append({'document_id':'config0','pointer':'/paths/workspace','before_value_sha256':self.f.rules[0]['before_value_sha256']})
  with self.assertRaises(SafeError):self.plan()
 def test_source_prefix_lookalike_refuse(self):
  self.f.documents[0]['content']['paths']['workspace']=self.f.machine_profile['source_roots'][0]['path']+'-lookalike/x';self.f.rules[0]['before_value_sha256']=digest(self.f.documents[0]['content']['paths']['workspace']);self.sync()
  with self.assertRaises(SafeError):self.plan()
 def test_binding_refs_not_self_relabelled(self):
  self.f.machine_profile['binding_refs']['packet_digest']='0'*64
  with self.assertRaises(SafeError):self.plan()
 def test_raw_plan_input_tamper_not_an_accepted_output(self):
  v=self.plan();v['inputs']['documents'][0]['content']['other']='changed';self.assertNotEqual(digest(v),digest(self.plan()))

class RelocationApply(unittest.TestCase):
 def setUp(self):
  from s06_fixtures import restored_relocation_fixture
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.f=restored_relocation_fixture(Path(self.tmp.name));self.plan=r.plan_relocation(self.f.documents,self.f.rules,machine_profile=self.f.machine_profile);self.before=(self.f.root/'restored/state/note.txt').read_bytes()
 def context(self,**kw):
  self.assertTrue(hasattr(r,'RelocationStaging'),'S06 guarded staging context not implemented')
  return r.RelocationStaging(sandbox=self.f.sandbox,output_root=self.f.output,restore_plan=self.f.restore_plan,restore_result=self.f.restore_result,trusted_files=self.f.trusted_files,capture_context=self.f.context,capture_policy=self.f.capture_policy,**kw)
 def call(self,ctx):return r.apply_relocation(self.plan,expected_inputs={**self.plan['inputs'],'trusted_plan_digest':digest(self.plan)},staging=ctx)
 def unchanged(self):self.assertEqual((self.f.root/'restored/state/note.txt').read_bytes(),self.before);self.assertTrue(self.f.original['key'].exists())
 def test_apply_outputs_expected_final_paths(self):
  receipt=self.call(self.context());value=__import__('json').loads((self.f.output/'state/note.txt').read_bytes());self.assertEqual(value['workspace'],str(self.f.root/'final-state/work'));self.assertEqual(value['identity']['agent'],'stable-agent');self.assertFalse(receipt['activation_allowed']);self.unchanged()
 def test_apply_plan_raw_input_drift(self):
  ctx=self.context();self.plan['changes'][0]['after_value']='/fixture/forged'
  with self.assertRaises(SafeError):self.call(ctx)
  self.assertFalse(self.f.output.exists());self.unchanged()
 def test_current_source_changed_after_constructor_refuses(self):
  ctx=self.context();(self.f.root/'restored/state/note.txt').write_bytes(b'changed')
  with self.assertRaises(SafeError):self.call(ctx)
  self.assertFalse(self.f.output.exists())
 def test_no_follow_and_parent_identity_races(self):
  ctx=self.context();old=self.f.sandbox.rename(self.f.root/'old-derived');self.f.sandbox.mkdir(mode=0o700)
  with self.assertRaises(SafeError):self.call(ctx)
  self.assertFalse(self.f.output.exists());self.unchanged()
 def test_fsync_noclobber_fail_closed(self):
  from unittest.mock import patch
  ctx=self.context()
  with patch('trasporto.quarantine._directory_sync',side_effect=OSError('injected')),self.assertRaises(SafeError):self.call(ctx)
  self.assertFalse(self.f.output.exists());self.unchanged()
 def test_existing_output_refuses(self):
  ctx=self.context();self.f.output.mkdir();(self.f.output/'unique').write_bytes(b'unique')
  with self.assertRaises(SafeError):self.call(ctx)
  self.assertEqual((self.f.output/'unique').read_bytes(),b'unique');self.unchanged()
 def test_unknown_inserted_entry_not_removed(self):
  def fault(stage,phase):
   if phase=='before-publication':(stage/'unknown').write_bytes(b'retain');raise SafeError('injected')
  ctx=self.context(fault=fault)
  with self.assertRaises(SafeError):self.call(ctx)
  self.assertTrue(list(self.f.sandbox.glob('.trasporto-relocation-*/unknown')));self.unchanged()
 def test_currentness_freeze_expiry_at_boundary_refuses(self):
  ctx=self.context();self.f.context.freeze_observer=lambda *a:(_ for _ in ()).throw(SafeError('freeze-drift'))
  with self.assertRaises(SafeError):self.call(ctx)
  self.assertFalse(self.f.output.exists());self.unchanged()
 def test_trusted_restore_file_hash_not_self_selected(self):
  self.f.trusted_files[0]['sha256']='0'*64
  with self.assertRaises(SafeError):self.context()
  self.assertFalse(self.f.output.exists());self.unchanged()

 def test_modified_source_before_constructor_not_authenticated_by_receipt(self):
  (self.f.root/'restored/state/note.txt').write_bytes(b'changed before constructor')
  with self.assertRaises(SafeError):self.call(self.context())
  self.assertFalse(self.f.output.exists())
 def test_unknown_source_entry_cannot_enter_derived_tree(self):
  (self.f.root/'restored/state/unknown').write_bytes(b'unknown')
  with self.assertRaises(SafeError):self.call(self.context())
  self.assertFalse(self.f.output.exists())
