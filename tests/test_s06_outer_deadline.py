"""Pure raw-input recomputation consumes the same operation deadline."""
import tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from trasporto import materialize,relocation
from trasporto.integrity import SafeError,digest
from s06_fixtures import materialization_fixture,materialization_controls,materialization_backend,restored_relocation_fixture
class WholeDeadline(unittest.TestCase):
 def test_materialization_recompute_cannot_reset_total_budget(self):
  with tempfile.TemporaryDirectory() as t:
   f=materialization_fixture(Path(t));c=materialization_controls(f);b=materialization_backend(f,c);clock=[100.0];real=materialize._plan_materialization
   def slow(*args,**kwargs):
    result=real(*args,**kwargs);clock[0]+=c.plan['inputs']['policy']['budgets']['total_seconds']+1;return result
   with patch.object(materialize.time,'monotonic',side_effect=lambda:clock[0]),patch.object(materialize,'_plan_materialization',side_effect=slow),self.assertRaises(SafeError):materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
   self.assertEqual(b.calls,[],'expired recomputation must not enter later ingress boundary');self.assertFalse(b.journal_root.exists())
 def test_relocation_recompute_cannot_reset_total_budget(self):
  with tempfile.TemporaryDirectory() as t:
   f=restored_relocation_fixture(Path(t));p=relocation.plan_relocation(f.documents,f.rules,machine_profile=f.machine_profile);s=relocation.RelocationStaging(sandbox=f.sandbox,output_root=f.output,restore_plan=f.restore_plan,restore_result=f.restore_result,trusted_files=f.trusted_files,capture_context=f.context,capture_policy=f.capture_policy);clock=[100.0];phases=[];s.fault=lambda stage,phase:phases.append(phase);real=relocation._plan_relocation
   def slow(*args,**kwargs):
    result=real(*args,**kwargs);clock[0]+=f.machine_profile['budgets']['total_seconds']+1;return result
   with patch.object(relocation.time,'monotonic',side_effect=lambda:clock[0]),patch.object(relocation,'_plan_relocation',side_effect=slow),self.assertRaises(SafeError):relocation.apply_relocation(p,expected_inputs={'documents':f.documents,'rules':f.rules,'machine_profile':f.machine_profile,'trusted_plan_digest':digest(p)},staging=s)
   self.assertEqual(phases,[],'expired recomputation must not enter later write boundary');self.assertFalse(f.output.exists())
 def test_early_expiry_during_validation_starts_no_bulk_io(self):
  from trasporto import transport
  with tempfile.TemporaryDirectory() as t:
   f=materialization_fixture(Path(t));c=materialization_controls(f);b=materialization_backend(f,c);clock=[100.0];shapes=[];real=relocation.capture._shape
   def shape(*args,**kwargs):
    result=real(*args,**kwargs);shapes.append(True);clock[0]=10000.;return result
   with patch.object(materialize.time,'monotonic',side_effect=lambda:clock[0]),patch.object(relocation.capture,'_shape',side_effect=shape),patch.object(transport,'_metadata',side_effect=AssertionError('late bulk read')),self.assertRaisesRegex(SafeError,'budget-exceeded'):materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
   self.assertEqual(len(shapes),1);self.assertFalse(b.journal_root.exists())
 def test_real_selected_tool_expiring_chunk_has_no_later_read_or_hash(self):
  import hashlib,time,os
  import s06_authority_fixtures as af
  from trasporto import transport
  real_canonical=af.canonical
  def larger(v):return real_canonical(v)+(b' '*262144 if v.get('generated-fixture-resource')=='node' else b'')
  with tempfile.TemporaryDirectory() as t,patch.object(af,'canonical',side_effect=larger):
   f=materialization_fixture(Path(t));c=materialization_controls(f);b=materialization_backend(f,c);real_hash=hashlib.sha256;real_fdopen=os.fdopen;updates=[];reads=[]
   real_monotonic=time.monotonic;offset=[0.0];deadlines=[];real_plan=materialize._plan_materialization
   def pinned_plan(*args,**kwargs):
    deadlines.append(kwargs['deadline']);return real_plan(*args,**kwargs)
   class Hash:
    def __init__(self,*args,**kwargs):self.h=real_hash(*args,**kwargs)
    def update(self,data):
     self.h.update(data)
     if len(data)==65536:
      updates.append(len(data))
      if len(deadlines)!=1:raise AssertionError('actual operation deadline was not pinned')
      offset[0]=max(offset[0],deadlines[0]-real_monotonic()+.01);time.sleep(1.05)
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
   with patch.object(materialize.time,'monotonic',side_effect=lambda:real_monotonic()+offset[0]),patch.object(materialize,'_plan_materialization',side_effect=pinned_plan),patch.object(transport.hashlib,'sha256',Hash),patch.object(transport.os,'fdopen',side_effect=lambda *a,**k:Stream(real_fdopen(*a,**k))),self.assertRaisesRegex(SafeError,'budget-exceeded'):materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
   self.assertEqual(updates,[65536]);self.assertEqual(reads,[65536]);self.assertEqual(b.calls,[]);self.assertFalse(b.journal_root.exists())
