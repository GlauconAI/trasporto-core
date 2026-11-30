"""Opt-in installed S04/S05/S06 -> S07 provenance chain. Authored, NOT RUN.

Use the exact installed package interpreter outside checkout with copied test
helpers and explicit native tool pins; never substitute an old wheel or HOME.
"""
import datetime as dt
import os
import tempfile
import unittest
from pathlib import Path
from trasporto.integrity import digest

REQUIRED=('TRASPORTO_TEST_OPENCLAW','TRASPORTO_TEST_NODE','TRASPORTO_TEST_S06_ROOT',
          'TRASPORTO_TEST_GIT','TRASPORTO_TEST_AGE','TRASPORTO_TEST_AGE_KEYGEN','TRASPORTO_TEST_RESTORE_RELEASE')


@unittest.skipUnless(all(os.environ.get(k) for k in REQUIRED),'explicit pinned generated native tools and parent required')
class InstalledAcceptanceChain(unittest.TestCase):
    def test_actual_native_chain_cannot_promote_freezing_into_acceptance(self):
        from s06_native_fixtures import native_materialization_fixture
        from s06_fixtures import materialization_controls,materialization_backend
        from trasporto import materialize,acceptance
        from test_acceptance import inventory,policy
        # The native helper runs real fixed capture/encryption/restore APIs.
        root=Path(tempfile.mkdtemp(prefix='s7-',dir=os.environ['TRASPORTO_TEST_S06_ROOT'])).resolve();root.chmod(0o700)
        fixture=native_materialization_fixture(self,root,os.environ['TRASPORTO_TEST_RESTORE_RELEASE'])
        controls=materialization_controls(fixture);backend=materialization_backend(fixture,controls)
        prior=fixture.store.read_current()['head']
        receipt=materialize.materialize_runtime(controls.plan,trusted_plan_digest=digest(controls.plan),
            evidence=controls.evidence,authorization=controls.grant,backend=backend)
        bound=controls.evidence['zero_writer_evidence']['binding']
        resources=[dict(category=category,subject_id=category if category in ('plugin','skill') else 'fixture-'+category,
            host_id=bound['target'],required=True,producer_ids=['fixture-probe'],max_age_seconds=3600)
            for category in sorted(acceptance.CATEGORIES-set(('source-writer','target-writer')))]
        for side in ('source','target'):
            for writer in backend.requirements['writer_classes']:
                resources.append(dict(category=side+'-writer',subject_id=writer,host_id=bound[side],required=True,producer_ids=['fixture-probe'],max_age_seconds=3600))
        inv={'schema':'trasporto-acceptance-inventory-v1','resources':resources}
        pol=policy(inv)
        context=acceptance.FixtureAcceptanceContext(backend=backend,materialization_plan=controls.plan,
            trusted_plan_digest=digest(controls.plan),trusted_journal_head_digest=receipt['journal_head_digest'],
            inventory=inv,selected_inventory_digest=digest(inv),observations=[],selected_observation_digests=[],
            binding=bound,freeze_watermark_digest=digest(controls.evidence['current_checkpoint']))
        # Existing S06 exact journal+root readback really runs; no forged summary.
        report=acceptance.evaluate_acceptance(context,pol,binding=bound,
            now=dt.datetime.fromisoformat(fixture.context.clock()))
        self.assertIn('post-activation-source-proof-unavailable',report['blockers'])
        self.assertFalse(report['hard_complete']);self.assertFalse(report['activation_allowed'])
        self.assertEqual(fixture.store.read_current()['head'],prior)
        # Context serialization/report re-ingress never becomes a proof source.
        from trasporto.integrity import SafeError
        with self.assertRaises(SafeError):acceptance.evaluate_acceptance(report,pol,binding=bound,
            now=dt.datetime.fromisoformat(fixture.context.clock()))
