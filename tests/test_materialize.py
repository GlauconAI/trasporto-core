import copy,tempfile,unittest
from pathlib import Path
from trasporto import materialize as m
from trasporto.integrity import SafeError,digest
from s06_fixtures import materialization_fixture
class MaterializationSpace(unittest.TestCase):
 def row(self,**kw):
  r=dict(filesystem_identity_digest=digest('disk1'),accepted_s05_peak=120,accepted_floor=260,relocation=30,retained_unique=20,final_copy=50,verify_scratch=10,metadata=5,reserve=5,observed_free_bytes=260,copy_mode='verified-copy');r.update(kw);return r
 def space(self,rows):
  self.assertTrue(hasattr(m,'compute_materialization_space'),'bounded per-filesystem space composition missing');return m.compute_materialization_space(rows)
 def test_numeric_full_coexistence_and_floor(self):
  s=self.space([self.row()]);self.assertEqual(s[0]['peak_bytes'],240);self.assertEqual(s[0]['required_free_bytes'],260)
 def test_one_byte_low_and_floor_cannot_replace_peak(self):
  with self.assertRaises(SafeError):self.space([self.row(observed_free_bytes=259)])
  self.assertEqual(self.space([self.row(accepted_floor=200)])[0]['required_free_bytes'],240)
 def test_rename_only_and_independent_second_disk(self):
  self.assertEqual(self.space([self.row(copy_mode='rename-only',final_copy=0,accepted_floor=100)])[0]['peak_bytes'],190)
  with self.assertRaises(SafeError):self.space([self.row(observed_free_bytes=999999),self.row(filesystem_identity_digest=digest('disk2'),accepted_s05_peak=150,accepted_floor=1,relocation=0,retained_unique=0,final_copy=0,verify_scratch=0,metadata=0,reserve=0,observed_free_bytes=149)])
 def test_unknown_bool_overflow_duplicate_refused(self):
  for value in [True,None,-1,2**63]:
   with self.subTest(value=value),self.assertRaises(SafeError):self.space([self.row(relocation=value)])
  with self.assertRaises(SafeError):self.space([self.row(),self.row()])
class MaterializationPlan(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.tmp=tempfile.TemporaryDirectory();cls.fixture=materialization_fixture(Path(cls.tmp.name))
 @classmethod
 def tearDownClass(cls):cls.tmp.cleanup()
 def setUp(self):self.f=self.fixture;self.restored=copy.deepcopy(self.f.restored);self.roots=copy.deepcopy(self.f.publications);self.inventory=[];self.policy=copy.deepcopy(self.f.materialization_policy)
 def call(self):return m.plan_materialization(self.restored,self.roots,inventory=self.inventory,policy=self.policy)
 def test_full_actual_restore_raw_bindings_and_fixed_roots(self):
  try:p=self.call()
  except SafeError as exc:self.fail('actual S05->relocation inputs cannot plan: '+str(exc))
  self.assertEqual(p['blockers'],[]);self.assertEqual(p['inputs']['restored'],self.restored);self.assertEqual(p['root_publications'],self.roots);self.assertEqual([a['kind'] for a in p['actions']],['prepare','publish','verify']);self.assertFalse(Path(self.roots[0]['final_root']['path']).exists())
 def test_rehashed_restore_summary_cannot_replace_full_plan(self):
  self.restored['restore_documents']['plan']['actions'].pop();self.policy['accepted_restore_digests'][0]=digest(self.restored['restore_documents']['plan'])
  with self.assertRaises(SafeError):self.call()
 def test_altered_last_content_manifest_refused(self):
  self.restored['content_manifest'][-1]['sha256']='0'*64
  with self.assertRaises(SafeError):self.call()
 def test_raw_result_failed_readback_refused(self):
  self.restored['restore_documents']['result']['receipt']['readback']['blockers'].append('failed');self.policy['accepted_restore_digests'][1]=digest(self.restored['restore_documents']['result'])
  with self.assertRaises(SafeError):self.call()
 def test_guard_environment_relocation_not_caller_ready_summary(self):
  for key in ['guard_subject_digest','accepted_relocation_digest','accepted_environment_digest']:
   self.policy[key]='0'*64
   with self.subTest(key=key),self.assertRaises(SafeError):self.call()
   self.policy=copy.deepcopy(self.f.materialization_policy)
 def test_floor_peak_and_freeze_not_reduced(self):
  for key in ['accepted_floor','accepted_s05_peak']:
   self.policy['per_filesystem_peak'][0][key]=1
   with self.subTest(key=key),self.assertRaises(SafeError):self.call()
   self.policy=copy.deepcopy(self.f.materialization_policy)
  self.policy['binding_refs']['freeze_policy_digest']='0'*64
  with self.assertRaises(SafeError):self.call()
 def test_source_final_alias_and_root_unknown_refuse_before_write(self):
  self.roots[0]['final_root']=copy.deepcopy(self.roots[0]['source_staging_root']);self.policy['final_roots_digest']=digest(self.roots)
  with self.assertRaises(SafeError):self.call()
 def test_constructor_backend_required_no_json_live_switch(self):
  with self.assertRaises(SafeError):m.materialize_runtime({},trusted_plan_digest='0'*64,evidence={},authorization={},backend={'real':True})
