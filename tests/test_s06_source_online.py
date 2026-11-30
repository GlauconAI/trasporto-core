"""S06 prestage keeps the authenticated SOURCE online; TARGET must be quiet."""
import copy,tempfile,unittest
from pathlib import Path
from trasporto import materialize
from trasporto.integrity import SafeError,digest
from s06_fixtures import materialization_fixture,materialization_controls,materialization_backend
from authority_store_fixtures import requirements,seal

def online_controls(f):
 c=materialization_controls(f);old=digest(c.writer_raw);c.writer_raw['source_classes']['process']=1;c.requirements=requirements(['target-writers']);wb=c.evidence['zero_writer_evidence'];wb['requirements']=c.requirements;wb['records']=[r for r in wb['records'] if r['kind']=='target-writers']
 for r in wb['records']:r['raw_result_digest']=digest(c.writer_raw);seal(r,'evidence_digest')
 c.evidence['selected_digests']=[digest(c.writer_raw) if h==old else h for h in c.evidence['selected_digests']];return c
class SourceOnlinePrestage(unittest.TestCase):
 def test_authenticated_source_online_target_zero_is_valid(self):
  with tempfile.TemporaryDirectory() as t:
   f=materialization_fixture(Path(t));c=online_controls(f);b=materialization_backend(f,c)
   try:r=materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
   except SafeError as exc:self.fail('legitimate S06 source-online/target-zero prestage refused: '+str(exc))
   self.assertFalse(r['activation']);self.assertFalse(r['operational_ready']);self.assertEqual(r['writers_started'],[]);self.assertEqual(c.writer_raw['source_classes']['process'],1);self.assertEqual(f.store.read_current()['checkpoint'],c.evidence['current_checkpoint'])
 def test_target_nonzero_unknown_or_missing_class_refuses_before_journal(self):
  for kind in ('nonzero','unknown','missing'):
   with self.subTest(kind=kind),tempfile.TemporaryDirectory() as t:
    f=materialization_fixture(Path(t));c=online_controls(f);raw=c.writer_raw;old=digest(raw)
    if kind=='missing':raw['target_classes'].pop('scheduled')
    else:raw['target_classes']['process']=1 if kind=='nonzero' else None
    for record in c.evidence['zero_writer_evidence']['records']:
     record['raw_result_digest']=digest(raw)
     if record['kind']=='target-writers':record['result']['classes']=copy.deepcopy(raw['target_classes']);record['result']['writer_count']=int(kind=='nonzero')
     seal(record,'evidence_digest')
    c.evidence['selected_digests']=[digest(raw) if h==old else h for h in c.evidence['selected_digests']];b=materialization_backend(f,c)
    with self.assertRaises(SafeError):materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
    self.assertFalse(b.journal_root.exists())
 def test_source_observation_unknown_or_class_missing_is_not_online_proof(self):
  for kind in ('unknown','missing'):
   with self.subTest(kind=kind),tempfile.TemporaryDirectory() as t:
    f=materialization_fixture(Path(t));c=online_controls(f);raw=c.writer_raw;old=digest(raw)
    if kind=='missing':raw['source_classes'].pop('scheduled')
    else:raw['source_classes']['process']=None
    for record in c.evidence['zero_writer_evidence']['records']:
     record['raw_result_digest']=digest(raw)
     if record['kind']=='target-writers':record['result']['classes']=copy.deepcopy(raw['target_classes']);record['result']['writer_count']=int(kind=='nonzero')
     seal(record,'evidence_digest')
    c.evidence['selected_digests']=[digest(raw) if h==old else h for h in c.evidence['selected_digests']];b=materialization_backend(f,c)
    with self.assertRaises(SafeError):materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
    self.assertFalse(b.journal_root.exists())
