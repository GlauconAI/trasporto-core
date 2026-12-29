"""Real no-follow selected fixture targets; cipher/provider doubles explicit."""
import copy,hashlib,os,stat,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from trasporto import materialize as m
from trasporto.integrity import SafeError,digest
from s06_fixtures import materialization_fixture,materialization_controls,materialization_backend
class ActualLinks(unittest.TestCase):
 def fixture(self,root,target_count=True):
  f=materialization_fixture(root,external_links=target_count,root_count=1,total_seconds=180);c=materialization_controls(f);b=materialization_backend(f,c);return f,c,b
 def call(self,c,b):return m.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
 def test_selected_target_disappearing_at_actual_readback_or_receipt_refuses(self):
  for phase in ('readback-before','receipt-before','receipt-after'):
   with self.subTest(phase=phase),tempfile.TemporaryDirectory() as t:
    f,c,b=self.fixture(Path(t));outside=f.root/'external-sentinel';hit=[]
    def fault(root,current):
     if current==phase and (phase!='readback-before' or b.active_root=='links'):outside.unlink();hit.append(current)
    b.fault=fault
    with self.assertRaisesRegex(SafeError,'publication-unknown'):self.call(c,b)
    self.assertEqual(hit,[phase]);self.assertFalse((b.journal_root/'receipt.json').exists());self.assertFalse(outside.exists());self.assertTrue((f.root/'source-links/refs/absolute').is_symlink())
 def test_selected_target_content_kind_or_identity_replacement_refuses(self):
  for mutation in ('content','same-bytes-new-inode','directory','symlink-chain'):
   with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as t:
    f,c,b=self.fixture(Path(t));outside=f.root/'external-sentinel';before=outside.read_bytes();replacement=f.root/'replacement';replacement.write_bytes(before)
    def fault(root,phase):
     if phase=='receipt-before':
      if mutation=='content':outside.write_bytes(b'changed selected external bytes')
      elif mutation=='same-bytes-new-inode':os.replace(replacement,outside)
      elif mutation=='directory':outside.unlink();outside.mkdir(mode=0o700)
      else:outside.unlink();outside.symlink_to(replacement)
    b.fault=fault
    with self.assertRaisesRegex(SafeError,'publication-unknown'):self.call(c,b)
    self.assertFalse((b.journal_root/'receipt.json').exists());self.assertTrue(outside.exists() or outside.is_symlink())
 def test_actual_internal_link_vector_changed_after_readback_refuses(self):
  with tempfile.TemporaryDirectory() as t:
   f,c,b=self.fixture(Path(t));final=next(Path(r['final_root']['path']) for r in f.publications if r['root_id']=='links')
   hit=[]
   def fault(root,phase):
    if phase=='receipt-after':
     (final/'refs/relative').unlink()
     (final/'refs/relative').symlink_to('missing')
     hit.append(phase)
   b.fault=fault
   with self.assertRaisesRegex(SafeError,'publication-unknown') as caught:self.call(c,b)
   self.assertEqual(hit,['receipt-after'],str(caught.exception))
   self.assertFalse((b.journal_root/'receipt.json').exists());self.assertEqual(os.readlink(final/'refs/relative'),'missing')
 def test_success_binds_fresh_selected_targets_and_complete_link_vector(self):
  with tempfile.TemporaryDirectory() as t:
   f,c,b=self.fixture(Path(t));selected=copy.deepcopy(b.external_targets);r=self.call(c,b);self.assertEqual(r['status'],'formal-runtime-materialized');self.assertFalse(r['activation_allowed']);self.assertEqual(r['writers_started'],[])
   self.assertTrue(b.proofs)
   for proof in b.proofs:self.assertEqual(proof['external_targets'],selected)
   actual=[v for proof in b.proofs for v in proof['link_vector']];self.assertEqual(sorted(actual,key=lambda x:x['key']['path']),sorted(f.restore_plan['inputs']['policy']['external_links'],key=lambda x:x['key']['path']));self.assertEqual(len(actual),2)
   self.assertEqual((f.root/'external-sentinel').read_bytes(),b'owned generated external target');self.assertEqual(len(list(f.root.glob('final-*/external-sentinel'))),0)
 def test_missing_extra_duplicate_unknown_or_outside_selection_before_journal(self):
  for change in ('missing','extra','duplicate','unknown-field','outside'):
   with self.subTest(change=change),tempfile.TemporaryDirectory() as t:
    f,c,b=self.fixture(Path(t));entry=copy.deepcopy(b.external_targets[0])
    if change=='missing':b.external_targets=[]
    elif change=='extra':b.external_targets.append(dict(entry,path=str(f.root/'unselected')))
    elif change=='duplicate':b.external_targets.append(entry)
    elif change=='unknown-field':b.external_targets[0]['extra']=True
    else:b.external_targets=[dict(entry,path='/unselected-live-target-must-not-open')]
    with self.assertRaises(SafeError):self.call(c,b)
    self.assertFalse(b.journal_root.exists());self.assertTrue((f.root/'external-sentinel').is_file())
 def direct(self,f,c,b):
  b.material_plan=copy.deepcopy(c.plan);b.budgets=copy.deepcopy(f.materialization_policy['budgets']);b.deadline=time.monotonic()+60
 def test_real_external_expiring_chunk_has_zero_next_read_and_no_output(self):
  from trasporto import transport
  from s06_fixtures import selected_external_observations
  with tempfile.TemporaryDirectory() as t:
   f,c,b=self.fixture(Path(t));(f.root/'external-sentinel').write_bytes(b'x'*(3*65536));b.external_targets=selected_external_observations(f);self.direct(f,c,b);b.deadline=time.monotonic()+1;real_hash=hashlib.sha256;real_fdopen=os.fdopen;updates=[];reads=[]
   class Hash:
    def __init__(self,*a,**kw):self.h=real_hash(*a,**kw)
    def update(self,data):
     self.h.update(data)
     if len(data)==65536:updates.append(len(data));time.sleep(1.05)
    def hexdigest(self):return self.h.hexdigest()
   class Stream:
    def __init__(self,s):self.s=s
    def __enter__(self):self.s.__enter__();return self
    def __exit__(self,*a):return self.s.__exit__(*a)
    def __getattr__(self,n):return getattr(self.s,n)
    def read(self,*a):
     data=self.s.read(*a)
     if len(data)==65536:reads.append(len(data))
     return data
   with patch.object(transport.hashlib,'sha256',Hash),patch.object(transport.os,'fdopen',side_effect=lambda *a,**k:Stream(real_fdopen(*a,**k))),self.assertRaisesRegex(SafeError,'budget-exceeded'):m._selected_external_targets(b)
   self.assertEqual(updates,[65536]);self.assertEqual(reads,[65536]);self.assertFalse(b.journal_root.exists())
 def test_cumulative_external_content_budget_is_not_reset_at_next_check(self):
  from trasporto import transport
  with tempfile.TemporaryDirectory() as t:
   f,c,b=self.fixture(Path(t));self.direct(f,c,b);b.budgets['max_total_input_bytes']=len((f.root/'external-sentinel').read_bytes());real=transport.os.fdopen;opens=[]
   def opening(*a,**kw):opens.append(1);return real(*a,**kw)
   with patch.object(transport.os,'fdopen',side_effect=opening):
    self.assertEqual(m._selected_external_targets(b),b.external_targets)
    with self.assertRaisesRegex(SafeError,'budget-exceeded'):m._selected_external_targets(b)
   self.assertEqual(opens,[1]);self.assertFalse(b.journal_root.exists())

 def test_recursive_target_file_budget_refuses_before_next_content_open(self):
  from trasporto import relocation,transport
  with tempfile.TemporaryDirectory() as t:
   root=Path(t);(root/'a').write_bytes(b'a'*80);(root/'b').write_bytes(b'b'*80);budgets={'max_depth':8,'max_items':10,'max_output_bytes':128};real=os.fdopen;opened=[]
   def opening(fd,*a,**kw):opened.append(os.fstat(fd).st_ino);return real(fd,*a,**kw)
   with patch.object(transport.os,'fdopen',side_effect=opening),self.assertRaisesRegex(SafeError,'budget-exceeded'):relocation._tree_snapshot(root,budgets,time.monotonic()+10)
   self.assertEqual(opened,[(root/'a').stat().st_ino])
 def test_multiple_selected_targets_share_exact_boundary_and_strict_limits(self):
  from trasporto import transport
  with tempfile.TemporaryDirectory() as t:
   f,c,b=self.fixture(Path(t),target_count=2);size=sum(Path(x['path']).stat().st_size for x in b.external_targets);self.assertEqual(len(b.external_targets),2)
   for label,limit in [('exact',size),('short',size-1),('items',size),('bool',True),('unknown',size)]:
    with self.subTest(limit=label):
     self.direct(f,c,b);b.external_work_bytes=0;b.external_work_items=0;b.budgets['max_total_input_bytes']=limit
     if label=='unknown':b.budgets['unknown_limit']=1
     if label=='items':b.budgets['max_items']=1
     real=os.fdopen;opened=[]
     def opening(fd,*a,**kw):opened.append(os.fstat(fd).st_ino);return real(fd,*a,**kw)
     with patch.object(transport.os,'fdopen',side_effect=opening):
      if label=='exact':self.assertEqual(m._selected_external_targets(b),b.external_targets)
      else:
       with self.assertRaises(SafeError):m._selected_external_targets(b)
     self.assertEqual(len(opened),2 if label=='exact' else 1 if label in ('short','items') else 0)
   self.assertFalse(b.journal_root.exists())

 def test_selected_descendant_path_limit_precedes_content_open(self):
  from trasporto import relocation,transport
  with tempfile.TemporaryDirectory() as t:
   root=Path(t);(root/('x'*80)).write_bytes(b'fixture');budgets={'max_depth':8,'max_items':10,'max_output_bytes':128,'max_path_bytes':len(str(root).encode())+40};real=os.fdopen;opened=[]
   def opening(fd,*a,**kw):opened.append(1);return real(fd,*a,**kw)
   with patch.object(transport.os,'fdopen',side_effect=opening),self.assertRaises(SafeError):relocation._tree_snapshot(root,budgets,time.monotonic()+10)
   self.assertEqual(opened,[])

 def test_symlink_text_bytes_share_the_recursive_byte_limit(self):
  from trasporto import relocation
  with tempfile.TemporaryDirectory() as t:
   root=Path(t);(root/'a').symlink_to('x'*80);(root/'b').symlink_to('y'*80);real=os.readlink;reads=[]
   def read(path,*a,**kw):reads.append(str(path));return real(path,*a,**kw)
   with patch.object(relocation.os,'readlink',side_effect=read),self.assertRaises(SafeError):relocation._tree_snapshot(root,{'max_depth':8,'max_items':10,'max_output_bytes':128},time.monotonic()+10)
   self.assertEqual(reads,[str(root/'a')])
 def test_real_directory_iteration_stops_after_first_expiring_entry(self):
  from trasporto import relocation
  with tempfile.TemporaryDirectory() as t:
   root=Path(t)
   for name in ('a','b','c'):(root/name).write_bytes(b'fixture')
   real=os.scandir;seen=[]
   class Scan:
    def __init__(self,path):self.scan=real(path)
    def __enter__(self):self.scan.__enter__();return self
    def __exit__(self,*a):return self.scan.__exit__(*a)
    def __iter__(self):return self
    def __next__(self):
     entry=next(self.scan);seen.append(entry.name)
     if len(seen)==1:time.sleep(.04)
     return entry
   with patch.object(relocation.os,'scandir',side_effect=Scan),self.assertRaisesRegex(SafeError,'budget-exceeded'):relocation._tree_snapshot(root,{'max_depth':8,'max_items':10,'max_output_bytes':128},time.monotonic()+.02)
   self.assertEqual(len(seen),1)
