"""Generated public-chain roots and durable per-root faults; no live inputs."""
import copy,json,tempfile,time,unittest,os
from pathlib import Path
from unittest.mock import patch
from trasporto import materialize as m
from trasporto.integrity import SafeError,digest
from s06_fixtures import materialization_fixture,materialization_controls,materialization_backend
class MultiRoot(unittest.TestCase):
 def case(self,root,n=2,old=False,*,total_seconds=60):
  f=materialization_fixture(root,root_count=n,old_roots=old,split_parents=True,total_seconds=total_seconds);c=materialization_controls(f);b=materialization_backend(f,c);return f,c,b
 def run_case(self,c,b):return m.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
 def test_two_and_four_roots_real_contents_modes_empty_dirs_and_history(self):
  for n in (2,4):
   with self.subTest(n=n),tempfile.TemporaryDirectory() as t:
    f,c,b=self.case(Path(t),n,total_seconds=120 if n==4 else 60);receipt=self.run_case(c,b);self.assertEqual(len(receipt['root_verifications']),n)
    for row in f.publications:
     final=Path(row['final_root']['path']);source=Path(row['source_staging_root']['path']);self.assertEqual(json.loads((final/'note.txt').read_text())['workspace'],str(final/'work'));self.assertEqual((final/'memory.txt').read_bytes(),(source/'memory.txt').read_bytes());self.assertEqual((final/'empty').stat().st_mode&0o777,0o750);self.assertEqual(list((final/'empty').iterdir()),[])
 def test_old_unique_tree_quarantine_no_merge_and_exact_link_vector(self):
  with tempfile.TemporaryDirectory() as t:
   f,c,b=self.case(Path(t),2,True,total_seconds=180);r=self.run_case(c,b);self.assertEqual(r['status'],'formal-runtime-materialized')
   for row in f.publications:
    final=Path(row['final_root']['path']);q=Path(row['quarantine_root']['path']);self.assertFalse((final/'unique-memory.txt').exists());self.assertEqual((q/'unique-memory.txt').read_bytes(),b'old unique '+row['root_id'].encode());self.assertEqual(os.readlink(q/'old-link'),'unique-memory.txt');self.assertEqual((q/'old-empty').stat().st_mode&0o777,0o750);self.assertEqual(list((q/'old-empty').iterdir()),[])
 def test_actual_last_final_payload_tamper_refuses(self):
  with tempfile.TemporaryDirectory() as t:
   f,c,b=self.case(Path(t));last=f.publications[-1]['root_id']
   def fault(root,phase):
    if phase=='readback-before' and Path(root)==Path(f.publications[-1]['final_root']['path']):(Path(root)/'memory.txt').write_bytes(b'changed after publication')
   b.fault=fault
   with self.assertRaisesRegex(SafeError,'publication-unknown'):self.run_case(c,b)
   self.assertFalse((b.journal_root/'receipt.json').exists());self.assertTrue(Path(f.publications[0]['final_root']['path']).exists())
 def test_journal_fork_unknown_never_auto_promotes(self):
  with tempfile.TemporaryDirectory() as t:
   f,c,b=self.case(Path(t));b.journal_root.mkdir();(b.journal_root/'000001.json').write_text('{}')
   with self.assertRaises(SafeError):self.run_case(c,b)
   self.assertEqual((b.journal_root/'000001.json').read_text(),'{}')
 def test_changed_old_unique_or_link_target_refuses_and_preserves(self):
  for name in ['unique-memory.txt','old-link']:
   with self.subTest(name=name),tempfile.TemporaryDirectory() as t:
    f,c,b=self.case(Path(t),2,True);old=Path(f.publications[-1]['final_root']['path'])
    if name=='old-link':(old/name).unlink();(old/name).symlink_to('different')
    else:(old/name).write_bytes(b'foreign change')
    with self.assertRaises(SafeError):self.run_case(c,b)
    self.assertTrue((old/name).exists() or (old/name).is_symlink());self.assertFalse((b.journal_root/'receipt.json').exists())
 def test_per_root_fixed_fault_boundaries_never_success(self):
  phases=['journal-intent-open','journal-intent-file-fsync','journal-intent-dir-fsync','copy-before','copy-after','quarantine-before','quarantine-after','publish-before','publish-after','journal-durable-file-fsync','journal-durable-dir-fsync','readback-before','readback-after']
  for rid in ('state','root1'):
   for phase in phases:
    with self.subTest(root=rid,phase=phase),tempfile.TemporaryDirectory() as t:
     f,c,b=self.case(Path(t),2,True,total_seconds=180);hit=[]
     def fault(root,current):
      if current==phase and b.active_root==rid:hit.append(current);raise SafeError('injected-fixed-boundary')
     b.fault=fault
     with self.assertRaises(SafeError) as caught:self.run_case(c,b)
     self.assertTrue(hit, str(caught.exception));self.assertFalse((b.journal_root/'receipt.json').exists())
     for sr in f.machine_profile['source_roots']:self.assertTrue((Path(sr['path'])/'memory.txt').is_file())
