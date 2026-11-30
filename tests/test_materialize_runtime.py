import copy,tempfile,unittest,json
from pathlib import Path
from trasporto import materialize as m
from trasporto.integrity import SafeError,digest
from s06_fixtures import materialization_fixture,materialization_controls,materialization_backend
class MaterializationRuntime(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.f=materialization_fixture(Path(self.tmp.name));self.c=materialization_controls(self.f)
 def backend(self,**kw):
  self.assertTrue(hasattr(m,'FixtureBackend'),'fixed fixture transaction backend absent');return materialization_backend(self.f,self.c,**kw)
 def call(self,b=None):return m.materialize_runtime(self.c.plan,trusted_plan_digest=digest(self.c.plan),evidence=self.c.evidence,authorization=self.c.grant,backend=b or self.backend())
 def test_actual_final_copy_content_modes_identity_and_journal(self):
  b=self.backend();r=self.call(b);self.assertEqual(r['status'],'formal-runtime-materialized');self.assertTrue(r['formal_runtime_materialized']);self.assertFalse(r['operational_ready']);self.assertFalse(r['activation']);self.assertEqual(r['writers_started'],[]);final=Path(self.f.publications[0]['final_root']['path']);self.assertEqual(json.loads((final/'note.txt').read_text())['workspace'],str(final/'work'));self.assertEqual((final/'note.txt').stat().st_mode&0o777,0o600);self.assertTrue(self.f.output.exists());self.assertTrue(b.journal_root.exists());self.assertNotEqual(r['root_verifications'][0]['physical_identity_digest'],self.f.publications[0]['expected_staging_identity_digest']);self.assertEqual(self.f.store.read_current()['checkpoint'],self.c.evidence['current_checkpoint'])
 def test_runtime_permit_or_caller_forged_grant_never_authorizes(self):
  b=self.backend();self.c.grant=copy.deepcopy(self.c.grant);self.c.grant['root_scopes'][0]['final_path']=str(self.f.root/'other')
  with self.assertRaises(SafeError):self.call(b)
  self.assertFalse(b.journal_root.exists());self.assertFalse(Path(self.f.publications[0]['final_root']['path']).exists())
 def test_schema2_zero_count_self_digest_not_authentication(self):
  b=self.backend(writer_reader=lambda:{**self.c.writer_raw,'target_classes':{'process':1,'scheduled':0}})
  with self.assertRaises(SafeError):self.call(b)
  self.assertFalse(b.journal_root.exists())
 def test_missing_writer_class_and_wrong_generation_refuse(self):
  b=self.backend();self.c.evidence['zero_writer_evidence']['records'][0]['result']['classes'].pop('scheduled')
  with self.assertRaises(SafeError):self.call(b)
  self.assertFalse(b.journal_root.exists())
 def test_guard_current_raw_changed_refuses_before_write(self):
  b=self.backend();b.guard_reader=lambda:{**self.f.restored['expected_guard'],'package':{**self.f.restored['expected_guard']['package'],'version':'0.1.0a99'}}
  with self.assertRaises(SafeError):self.call(b)
  self.assertFalse(b.journal_root.exists())
 def test_freeze_unknown_before_write_refuses(self):
  b=self.backend();self.f.context.freeze_observer=lambda *a:(_ for _ in ()).throw(SafeError('unknown-current'))
  with self.assertRaises(SafeError):self.call(b)
  self.assertFalse(b.journal_root.exists())
 def test_source_content_changed_after_constructor_refuse(self):
  b=self.backend();(self.f.output/'state/note.txt').write_bytes(b'foreign')
  with self.assertRaises(SafeError):self.call(b)
  self.assertFalse(b.journal_root.exists())
 def test_publish_after_fault_retains_actual_root_no_success(self):
  b=self.backend(fault=lambda root,phase:(_ for _ in ()).throw(SafeError('injected')) if phase=='publish-after' else None)
  with self.assertRaisesRegex(SafeError,'publication-unknown'):self.call(b)
  self.assertTrue(Path(self.f.publications[0]['final_root']['path']).exists());self.assertTrue(b.journal_root.exists());self.assertFalse((b.journal_root/'receipt.json').exists())
 def test_unknown_inserted_child_before_publish_preserved(self):
  foreign=[]
  def fault(root,phase):
   if phase=='copy-after':p=Path(root)/'foreign';p.write_bytes(b'retain unknown');foreign.append(p)
  b=self.backend(fault=fault)
  with self.assertRaises(SafeError):self.call(b)
  self.assertEqual(len(foreign),1);self.assertEqual(foreign[0].read_bytes(),b'retain unknown');self.assertFalse(Path(self.f.publications[0]['final_root']['path']).exists())
 def test_existing_unresolved_journal_never_auto_promote(self):
  b=self.backend();b.journal_root.mkdir();(b.journal_root/'unknown').write_bytes(b'foreign retained')
  with self.assertRaises(SafeError):self.call(b)
  self.assertEqual((b.journal_root/'unknown').read_bytes(),b'foreign retained')
 def test_outer_deadline_expired_at_copy_boundary_no_later_publish(self):
  b=self.backend()
  def fault(root,phase):
   if phase=='copy-after':b.deadline=0
  b.fault=fault
  with self.assertRaises(SafeError):self.call(b)
  self.assertFalse(Path(self.f.publications[0]['final_root']['path']).exists())
 def test_rename_only_moves_selected_derived_root_without_second_copy(self):
  self.f.materialization_policy['per_filesystem_peak'][0].update(copy_mode='rename-only',final_copy=0);self.c=materialization_controls(self.f);b=self.backend();r=self.call(b);self.assertEqual(r['status'],'formal-runtime-materialized');self.assertFalse(Path(self.f.publications[0]['source_staging_root']['path']).exists());self.assertTrue(Path(self.f.publications[0]['final_root']['path']).exists())
 def test_expired_selected_grant_at_boundary_cannot_publish(self):
  b=self.backend();old=self.f.context.clock
  def fault(root,phase):
   if phase=='copy-after':self.f.context.clock=lambda:self.c.grant['expires_at']
  b.fault=fault
  with self.assertRaises(SafeError):self.call(b)
  self.assertFalse(Path(self.f.publications[0]['final_root']['path']).exists());self.f.context.clock=old
 def test_actual_selected_last_tool_changed_after_publication_refuses(self):
  b=self.backend();tool=Path(self.f.environment.target['resources'][-1]['resolution_chain'][-1]['path'])
  def fault(root,phase):
   if phase=='readback-before':tool.write_bytes(b'changed actual selected tool')
  b.fault=fault
  with self.assertRaises(SafeError):self.call(b)
  self.assertFalse((b.journal_root/'receipt.json').exists())
 def test_generation_operation_semantic_join_cannot_rename_domains(self):
  for key in ('capture_generation_id','authority_target_generation','capture_set_sha256'):
   b=self.backend();before=copy.deepcopy(self.c.evidence);self.c.evidence['target_proof_inputs']['generation_join'][key]='a'*64
   with self.subTest(key=key),self.assertRaises(SafeError):self.call(b)
   self.assertFalse(b.journal_root.exists());self.c.evidence=before
 def test_real_file_and_directory_fsync_errors_refuse_no_success(self):
  from unittest.mock import patch
  import os
  for kind in ('file','directory'):
   b=self.backend();real=os.fsync;armed=[];hit=[]
   def fault(root,phase):
    if phase=='journal-intent-open':armed.append(True)
   b.fault=fault
   def fsync(fd):
    import stat
    if armed and (stat.S_ISDIR(os.fstat(fd).st_mode))==(kind=='directory'):hit.append(fd);raise OSError('injected actual fsync')
    return real(fd)
   with patch.object(os,'fsync',side_effect=fsync),self.subTest(kind=kind),self.assertRaises(SafeError):self.call(b)
   self.assertTrue(hit);self.assertFalse((b.journal_root/'receipt.json').exists())
   # The next case uses a separately selected journal namespace, never resumes.
   self.f.root.joinpath('materialization-journal').rename(self.f.root/('failed-journal-'+kind))
 def test_durable_journal_inspection_and_inert_withdrawal_current_binding(self):
  self.assertTrue(hasattr(m,'plan_fixture_withdrawal'),'fixed readonly withdrawal proposal missing');b=self.backend();r=self.call(b);proposal=m.plan_fixture_withdrawal(self.c.plan,trusted_plan_digest=digest(self.c.plan),trusted_journal_head_digest=r['journal_head_digest'],backend=b);self.assertFalse(proposal['executable']);self.assertFalse(proposal['activation']);self.assertEqual(len(proposal['actions']),1);self.assertTrue(Path(self.f.publications[0]['final_root']['path']).exists())
  with self.assertRaises(SafeError):m.plan_fixture_withdrawal(self.c.plan,trusted_plan_digest=digest(self.c.plan),trusted_journal_head_digest='0'*64,backend=b)
 def test_journal_tamper_fork_and_unknown_retain_without_resume(self):
  self.assertTrue(hasattr(m,'inspect_fixture_journal'),'fixed journal inspector absent');b=self.backend();r=self.call(b);unknown=b.journal_root/'unknown';unknown.write_bytes(b'foreign retained')
  with self.assertRaises(SafeError):m.inspect_fixture_journal(self.c.plan,trusted_plan_digest=digest(self.c.plan),trusted_journal_head_digest=r['journal_head_digest'],backend=b)
  self.assertEqual(unknown.read_bytes(),b'foreign retained')
 def test_withdrawal_after_actual_content_change_refuses(self):
  self.assertTrue(hasattr(m,'plan_fixture_withdrawal'),'fixed readonly withdrawal proposal missing');b=self.backend();r=self.call(b);(Path(self.f.publications[0]['final_root']['path'])/'note.txt').write_bytes(b'foreign change')
  with self.assertRaises(SafeError):m.plan_fixture_withdrawal(self.c.plan,trusted_plan_digest=digest(self.c.plan),trusted_journal_head_digest=r['journal_head_digest'],backend=b)
