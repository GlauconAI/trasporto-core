"""Fixed verifier supervision, distinct from immutable raw capture validation.

Cipher fixtures are unit-only; child verifier/hashes and sampled RSS are real.
"""
import copy,json,subprocess,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from trasporto import restore,layers,transport,capture_backends as cb
from trasporto.integrity import SafeError,digest
from restore_unit_fixtures import fixture_at,fake_unseal

CAPS=('max_memory_bytes','max_scratch_bytes','max_entries','max_depth','max_artifact_bytes','max_command_bytes')

class VerifierResourceCaps(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve();self.f=fixture_at(self.root)
 def call(self):
  self.f['plan']=restore.plan_restore(self.f['profile'],self.f['manifest'],inventory=self.f['inventory'],policy=self.f['policy']);self.assertEqual(self.f['plan']['blockers'],[])
  with patch.object(restore,'unseal_file',side_effect=fake_unseal):return restore.restore_layers(self.f['plan'],trusted_plan_digest=digest(self.f['plan']),backends=self.f['backends'])
 def source(self,**kw):
  cp=self.f['backends']['execution_context'].capture_policy
  return layers._capture_source({'root':cp['output_root'],'manifest':self.f['manifest']['capture_set']['document'],'trusted_sha256':self.f['policy']['trusted_capture_set_sha256']},{'binding':cp['binding'],'capture_policy':cp,'output_root':self.f['policy']['output_root']},**kw)
 def watch(self,seen):
  real=cb.run_bounded
  def worker(argv,output,**kw):
   request=json.loads(Path(argv[-1]).read_text());seen.append((copy.deepcopy(kw['budgets']),request));return real(argv,output,**kw)
  return worker
 def test_target_stricter_caps_apply_to_real_full_verifier_without_raw_policy_change(self):
  b=self.f['policy']['budgets'];b.update(max_memory_bytes=64*1024**2,max_scratch_bytes=128*1024**2,max_entries=9000,max_depth=24,max_payload_bytes=32*1024**2,max_command_stdout=500000)
  raw=copy.deepcopy(self.f['backends']['execution_context'].capture_policy);seen=[]
  with patch.object(cb,'run_bounded',side_effect=self.watch(seen)):result=self.call()
  self.assertFalse(result['committed']);self.assertEqual(len(seen),1);actual,request=seen[0];expected=restore._native_budgets(b)
  for k in CAPS:
   with self.subTest(cap=k):self.assertEqual(actual[k],min(raw['budgets'][k],expected[k]),k)
  self.assertEqual(request['policy']['capture_policy'],raw);self.assertNotIn('supervisor_budgets',request)
  self.assertLessEqual(actual['deadline_seconds'],b['command_seconds']);self.assertEqual((self.root/'restored/state/note.txt').read_bytes(),b'generated fixture\n')
 def test_looser_target_never_widens_stricter_source_caps(self):
  b=self.f['policy']['budgets'];raw=self.f['backends']['execution_context'].capture_policy['budgets'];b.update(max_memory_bytes=raw['max_memory_bytes']*2,max_scratch_bytes=raw['max_scratch_bytes']*2,max_entries=raw['max_entries']*2,max_depth=raw['max_depth']*2,max_payload_bytes=raw['max_artifact_bytes']*2,max_command_stdout=raw['max_command_bytes']*2)
  seen=[]
  with patch.object(cb,'run_bounded',side_effect=self.watch(seen)):self.call()
  for k in CAPS:self.assertEqual(seen[0][0][k],raw[k],k)
 def test_source_default_supervision_preserves_capture_caps(self):
  seen=[]
  with patch.object(cb,'run_bounded',side_effect=self.watch(seen)):self.source(deadline=time.monotonic()+30)
  raw=self.f['backends']['execution_context'].capture_policy['budgets']
  for k in CAPS:self.assertEqual(seen[0][0][k],raw[k])
 def test_unknown_missing_and_invalid_constructor_caps_refuse_before_child(self):
  valid=copy.deepcopy(self.f['backends']['execution_context'].capture_policy['budgets']);bad=[]
  v=dict(valid,unknown=1);bad.append(v);v=dict(valid);v.pop('max_memory_bytes');bad.append(v)
  for k,value in [('max_memory_bytes',True),('max_scratch_bytes',0),('max_command_bytes','1000'),('deadline_seconds',-1)]:v=dict(valid);v[k]=value;bad.append(v)
  with patch.object(cb,'run_bounded') as worker,patch.object(transport,'OwnedTree',wraps=transport.OwnedTree) as tree:
   for v in bad:
    with self.subTest(caps=v),self.assertRaises(SafeError):self.source(deadline=time.monotonic()+30,supervisor_budgets=v)
  worker.assert_not_called();tree.assert_not_called()
 def test_constructor_caps_cannot_bypass_supervision_without_deadline(self):
  caps=copy.deepcopy(self.f['backends']['execution_context'].capture_policy['budgets'])
  with patch.object(cb,'run_bounded') as worker,self.assertRaises(SafeError):self.source(supervisor_budgets=caps)
  worker.assert_not_called()
 def test_constructor_remaining_time_can_only_shorten_outer_deadline(self):
  caps=copy.deepcopy(self.f['backends']['execution_context'].capture_policy['budgets']);caps['deadline_seconds']=1;seen=[]
  with patch.object(cb,'run_bounded',side_effect=self.watch(seen)):self.source(deadline=time.monotonic()+30,supervisor_budgets=caps)
  self.assertEqual(seen[0][0]['deadline_seconds'],1)
 def test_expired_outer_deadline_refuses_even_with_large_constructor_time(self):
  caps=copy.deepcopy(self.f['backends']['execution_context'].capture_policy['budgets'])
  with patch.object(cb,'run_bounded') as worker,self.assertRaises(SafeError):self.source(deadline=time.monotonic()-.1,supervisor_budgets=caps)
  worker.assert_not_called()
 def test_real_retained_rss_fault_is_refused_without_staging_publication(self):
  self.f['policy']['budgets']['max_memory_bytes']=32*1024**2;real=cb.run_bounded;inspect=cb.inspect_process_budget;seen=[];pids=[]
  def worker(argv,output,**kw):
   seen.append(kw['budgets']['max_memory_bytes']);argv=list(argv);self.assertIn('_verify_source_capture_worker',argv[4]);argv[4]='import time; retained_allocation=bytearray(96*1024*1024);time.sleep(.6);'+argv[4];return real(argv,output,**kw)
  def sampled(pid,*a):pids.append(pid);return inspect(pid,*a)
  with patch.object(cb,'run_bounded',side_effect=worker),patch.object(cb,'inspect_process_budget',side_effect=sampled),self.assertRaisesRegex(SafeError,'budget-exceeded'):self.call()
  self.assertEqual(seen,[32*1024**2]);self.assertFalse(Path(self.f['policy']['output_root']).exists());self.assertTrue(pids)
  for pid in set(pids):self.assertEqual(subprocess.run(['/bin/ps','-p',str(pid),'-o','pid='],capture_output=True,text=True).stdout.strip(),'')
