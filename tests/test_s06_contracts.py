"""New-feature contract RED is distinct from an existing-product defect."""
import importlib,unittest,copy,tempfile,json
from pathlib import Path
from trasporto.integrity import SafeError,read_json
class Contracts(unittest.TestCase):
 def implementation(self):
  try:return importlib.import_module('trasporto.relocation')
  except ModuleNotFoundError:self.fail('S06 strict record validator not implemented')
 def test_unknown_record_cannot_validate(self):
  m=self.implementation()
  with self.assertRaises(SafeError):m.validate('unrecognized',{})
 def test_closed_file_rejects_extra_and_bool_integer(self):
  m=self.implementation();v={'logical_root':'state','relative_path':'x','bytes':0,'sha256':'a'*64,'mode':0o600};m.validate('File',v)
  for key,value in [('bytes',True),('mode',0o7777),('extra',1)]:
   with self.subTest(key=key),self.assertRaises(SafeError):m.validate('File',dict(v,**{key:value}))
 def test_duplicate_and_nonfinite_json_refused(self):
  self.implementation()
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'x'
   for data in [b'{"x":1,"x":2}',b'{"x":NaN}',b'\xff']:
    p.write_bytes(data)
    with self.assertRaises(SafeError):read_json(p)
 def test_fixture_grant_not_runtime_permit(self):
  m=self.implementation()
  with self.assertRaises(SafeError):m.validate('FixturePublicationGrant',{'schema':2,'permit_digest':'a'*64})
 def test_strict_budget_all_fields_required_and_no_infinity(self):
  m=self.implementation()
  for bad in [{}, {'total_seconds':float('inf')}, {'total_seconds':True}]:
   with self.assertRaises(SafeError):m.validate('Budget',bad)
 def test_cross_domain_evidence_is_not_capture_binding(self):
  m=self.implementation()
  with self.assertRaises(SafeError):m.validate('BindingRefs',{'binding':{'operation':'op'}})
