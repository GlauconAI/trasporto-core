"""A selected well-formed guard subject still must match actual authority target."""
import tempfile,unittest
from pathlib import Path
from trasporto import materialize
from trasporto.integrity import SafeError,digest
from s06_fixtures import materialization_fixture,materialization_controls,materialization_backend
class ActualGuardBinding(unittest.TestCase):
 def test_well_formed_guard_wrong_target_identity_cannot_publish(self):
  with tempfile.TemporaryDirectory() as t:
   f=materialization_fixture(Path(t));g=f.restored['expected_guard'];g['identity']['platform_uuid_digest']=digest('different-generated-platform');g['identity']['identity_digest']=digest({k:v for k,v in g['identity'].items() if k!='identity_digest'});g['launch_request']['host_identity_digest']=g['identity']['identity_digest'];f.materialization_policy['guard_subject_digest']=digest(g);c=materialization_controls(f);b=materialization_backend(f,c)
   with self.assertRaises(SafeError):materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
   self.assertFalse(b.journal_root.exists())
 def test_independent_guard_and_currentness_negatives_before_journal(self):
  import copy
  cases=('physical-identity','argv','extra-argv','node-content','wrapper-content','working-directory','packet','head')
  for kind in cases:
   with self.subTest(kind=kind),tempfile.TemporaryDirectory() as t:
    f=materialization_fixture(Path(t));c=materialization_controls(f);b=materialization_backend(f,c)
    if kind=='physical-identity':
     from s06_authority_fixtures import fixture_identity
     actual=fixture_identity(f.root);actual['platform_uuid_digest']=digest('same-logical-host-other-device');actual['identity_digest']=digest({k:v for k,v in actual.items() if k!='identity_digest'});b.target_identity_reader=lambda:actual
    elif kind in ('argv','extra-argv','working-directory'):
     g=copy.deepcopy(b.guard)
     if kind=='argv':g['launch_request']['argv'][-1]='18790'
     elif kind=='extra-argv':g['launch_request']['argv'].append('--extra')
     else:g['service']['working_directory']=str(f.root/'different-home')
     b.guard_reader=lambda:g
    elif kind in ('node-content','wrapper-content'):
     item=next(x for x in b.guard['tools'] if x['id']==('node' if kind=='node-content' else 'guard'));Path(item['path']).write_bytes(b'tampered real selected bytes')
    elif kind=='packet':Path(f.context.binding['packet']['canonical_path']).write_bytes(b'tampered packet')
    else:
     current=f.store.read_current();current['head']=copy.deepcopy(current['head']);current['head']['checkpoint_digest']=digest('different-head');f.context.current_reader=lambda:current
    with self.assertRaises(SafeError):materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
    self.assertFalse(b.journal_root.exists())
