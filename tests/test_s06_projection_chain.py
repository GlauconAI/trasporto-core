"""Separate zero-decision generated quarantine, real worker and public S05 path."""
import tempfile,unittest
from pathlib import Path
from trasporto.integrity import SafeError
from s06_fixtures import materialization_fixture
class ProjectionChain(unittest.TestCase):
 def test_actual_projected_s05_restore_is_admitted_without_reusing_raw_cache(self):
  with tempfile.TemporaryDirectory() as t:
   try:f=materialization_fixture(Path(t),root_count=2,quarantine=True)
   except SafeError as exc:self.fail('genuine projected S05 content refused by relocation: '+str(exc))
   self.assertEqual(len(f.restored['projection_proof_refs']),1);p=f.restored['projection_proof_refs'][0]['document'];self.assertEqual(p['unresolved_decision_count'],0);self.assertEqual(p['cache_rows_before'],1);self.assertEqual(p['cache_rows_after'],0)
 def test_final_quarantine_mints_new_actual_root_proof(self):
  from trasporto import materialize
  from s06_fixtures import materialization_controls,materialization_backend
  self.assertTrue(hasattr(materialize,'_fresh_quarantine_target'),'actual final quarantine proof reader absent')
  with tempfile.TemporaryDirectory() as t:
   f=materialization_fixture(Path(t),root_count=2,quarantine=True,total_seconds=180);c=materialization_controls(f);b=materialization_backend(f,c);r=materialize.materialize_runtime(c.plan,trusted_plan_digest=__import__('trasporto.integrity',fromlist=['digest']).digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b);self.assertEqual(r['status'],'formal-runtime-materialized');proofs=[p for root in b.proofs for p in root['target_proofs']];self.assertEqual(len(proofs),1);old=f.restored['projection_proof_refs'][0]['document'];self.assertNotEqual(proofs[0]['physical_database_identity_digest'],old['physical_database_identity_digest']);self.assertNotEqual(proofs[0]['formal_roots_digest'],old['formal_roots_digest']);self.assertEqual(proofs[0]['unresolved_decision_count'],0);self.assertTrue(proofs[0]['cache_nonreuse_verified'])
 def test_unresolved_decisions_block_without_deleting_history(self):
  from trasporto import materialize
  from trasporto.integrity import digest
  from s06_fixtures import materialization_controls,materialization_backend
  with tempfile.TemporaryDirectory() as t:
   f=materialization_fixture(Path(t),root_count=2,quarantine=True,unresolved=True);source=f.root/'source-state/state/openclaw-quarantine.sqlite';before=source.read_bytes();c=materialization_controls(f);b=materialization_backend(f,c)
   with self.assertRaisesRegex(SafeError,'publication-unknown'):materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
   self.assertEqual(source.read_bytes(),before);self.assertFalse((b.journal_root/'receipt.json').exists());self.assertEqual(f.restored['projection_proof_refs'][0]['document']['unresolved_decision_count'],1)
 def test_same_inode_rename_still_requires_new_path_and_full_proof(self):
  from trasporto import materialize
  from trasporto.integrity import digest
  from trasporto.inventory import physical_identity
  from s06_fixtures import materialization_controls,materialization_backend
  with tempfile.TemporaryDirectory() as t:
   f=materialization_fixture(Path(t),root_count=2,quarantine=True,total_seconds=180);f.materialization_policy['per_filesystem_peak'][0].update(copy_mode='rename-only',final_copy=0);source=f.output/'state/state/openclaw-quarantine.sqlite';oldstat=source.stat();oldidentity=physical_identity(source);c=materialization_controls(f);b=materialization_backend(f,c);r=materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b);final=Path(f.publications[0]['final_root']['path'])/'state/openclaw-quarantine.sqlite';self.assertEqual((oldstat.st_dev,oldstat.st_ino),(final.stat().st_dev,final.stat().st_ino));proof=next(p for obs in b.proofs for p in obs['target_proofs']);self.assertNotEqual(oldidentity,proof['physical_database_identity_digest']);self.assertEqual(proof['physical_database_identity_digest'],physical_identity(final));self.assertTrue(proof['cache_nonreuse_verified']);self.assertEqual(len(r['root_verifications']),2)
 def test_staging_projection_document_cannot_be_publication_proof(self):
  from trasporto import materialize
  from trasporto.integrity import digest
  from s06_fixtures import materialization_controls,materialization_backend
  with tempfile.TemporaryDirectory() as t:
   f=materialization_fixture(Path(t),root_count=2,quarantine=True);c=materialization_controls(f);b=materialization_backend(f,c);c.evidence['target_proof_inputs']['projections']=[f.restored['projection_proof_refs'][0]['document']]
   with self.assertRaises(SafeError):materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
   self.assertFalse(b.journal_root.exists())
