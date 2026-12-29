"""Same sampled group facts, and explicit primary/retained-cleanup failures."""
import os,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from trasporto import capture_backends as cb,s06_validation as fixed
from trasporto.integrity import SafeError
from trasporto.transport import _RetainedChild,_stop_owned_process

class SupervisorRegression(unittest.TestCase):
 def test_expired_pair_retains_primary_and_unknown_cleanup_without_io(self):
  class Tree:
   root=Path('/not-opened')
   def cleanup(self,**kw):raise SafeError('cleanup-unknown')
  pair=fixed._CurrentPair('test',{},time.monotonic()-1);pair.tree=Tree()
  with self.assertRaisesRegex(SafeError,'budget-exceeded.*cleanup-unknown.*owned-retained'):
   pair.__exit__(SafeError,SafeError('budget-exceeded'),None)
 def test_independent_unknown_cleanup_is_never_hidden(self):
  class Tree:
   root=Path('/not-opened')
   def cleanup(self,**kw):raise SafeError('cleanup-unknown')
  pair=fixed._CurrentPair('test',{},time.monotonic()-1);pair.tree=Tree()
  with self.assertRaisesRegex(SafeError,'^cleanup-unknown$'):
   pair.__exit__(SafeError,SafeError('source-drift'),None)
 def budgets(self):return {'max_depth':8,'max_entries':100,'max_scratch_bytes':1024*1024,'max_memory_bytes':512*1024*1024}
 def test_fixed_group_selection_still_filters_other_groups(self):
  seen=[]
  def ps(argv,**kw):
   seen.append(argv);return subprocess.CompletedProcess(argv,0,b'123 4\n999 1000000\n')
  with tempfile.TemporaryDirectory() as t,patch.object(cb.subprocess,'run',side_effect=ps):
   self.assertEqual(cb.inspect_process_budget(123,self.budgets(),Path(t),deadline=time.monotonic()+1),4096)
  self.assertEqual(seen,[['/bin/ps','-g','123','-o','pgid=,rss=']])
 def test_ps_nonzero_empty_oversized_and_deadline_are_not_healthy(self):
  for code,data in [(1,b''),(0,b''),(0,b'malformed\n'),(0,b'x'*(8*1024*1024+1))]:
   with self.subTest(code=code,size=len(data)),tempfile.TemporaryDirectory() as t,patch.object(cb.subprocess,'run',return_value=subprocess.CompletedProcess([],code,data)),self.assertRaises(SafeError):cb.inspect_process_budget(123,self.budgets(),Path(t),deadline=time.monotonic()+1)
  with tempfile.TemporaryDirectory() as t,patch.object(cb.subprocess,'run') as process,self.assertRaisesRegex(SafeError,'budget-exceeded'):cb.inspect_process_budget(123,self.budgets(),Path(t),deadline=time.monotonic()-1)
  process.assert_not_called()
  with tempfile.TemporaryDirectory() as t,patch.object(cb.subprocess,'run',side_effect=subprocess.TimeoutExpired('ps',.01)),self.assertRaises(subprocess.TimeoutExpired):cb.inspect_process_budget(123,self.budgets(),Path(t),deadline=time.monotonic()+1)
 def test_real_group_descendant_rss_and_retained_exit(self):
  # Report readiness from the descendant only after both buffers are resident.
  child="import time; x=b'x'*(24*1024*1024); print('ready',flush=True); time.sleep(10)"
  program=f"""import subprocess,sys
x=b'x'*(24*1024*1024)
subprocess.run([sys.executable,"-I","-B","-c",{child!r}],timeout=15,check=True)
"""
  with tempfile.TemporaryDirectory() as t:
   p=subprocess.Popen([sys.executable,'-I','-B','-c',program],start_new_session=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL);owner=_RetainedChild(p)
   try:
    import select
    self.assertTrue(select.select([p.stdout],[],[],5)[0], 'descendant readiness timed out')
    self.assertEqual(p.stdout.readline().strip(),b'ready')
    b=self.budgets();rss=cb.inspect_process_budget(p.pid,b,Path(t),deadline=time.monotonic()+1);self.assertGreater(rss,48*1024*1024);self.assertTrue(__import__('trasporto.transport',fromlist=['_group_has_live_members'])._group_has_live_members(p.pid,_ownership=owner));b['max_memory_bytes']=32*1024*1024
    with self.assertRaisesRegex(SafeError,'budget-exceeded'):cb.inspect_process_budget(p.pid,b,Path(t),deadline=time.monotonic()+1)
   finally:_stop_owned_process(p,ownership=owner)
   self.assertIsNotNone(p.returncode)
   p=subprocess.Popen([sys.executable,'-I','-B','-c','pass'],start_new_session=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL);owner=_RetainedChild(p)
   try:
    until=time.monotonic()+2
    while owner.status() is None:
     self.assertLess(time.monotonic(),until);time.sleep(.005)
    self.assertGreaterEqual(cb.inspect_process_budget(p.pid,self.budgets(),Path(t),deadline=time.monotonic()+1),0);self.assertFalse(__import__('trasporto.transport',fromlist=['_group_has_live_members'])._group_has_live_members(p.pid,_ownership=owner))
   finally:_stop_owned_process(p,ownership=owner)

 def test_deleted_known_leaf_cannot_escape_paired_complete_pass(self):
  from s06_fixtures import materialization_fixture,materialization_controls
  with tempfile.TemporaryDirectory() as t:
   f=materialization_fixture(Path(t),root_count=1);c=materialization_controls(f);deadline=time.monotonic()+10
   with self.assertRaises((SafeError,OSError)):
    with fixed._CurrentPair('deleted-leaf',f.context.binding,deadline) as pair:
     with fixed._CurrentSnapshot.open(f.context,f.context.binding,'materialization-current',f.capture_policy,deadline=deadline,budgets=f.materialization_policy['budgets'],restore_budget=f.restore_plan['inputs']['policy']['budgets'],materialization=True,environment_followup=True,pair=pair) as proof:
      (proof.root/'request.json').unlink();proof.await_guard();self.fail('deleted known leaf accepted')
