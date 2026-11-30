"""Versioned fixture authority/store persistence and integrity regressions."""
import copy
import json
from unittest.mock import patch
import tempfile
import unittest
from pathlib import Path
from trasporto import authority_events as ae
from trasporto.authority_store import AuthorityStore,StoreError
from trasporto.integrity import SafeError,digest,canonical
from s07_fixtures import post_activation_fixture
from authority_store_fixtures import inputs


class VersionedS07Store(unittest.TestCase):
    def envelope(self,f):
        action={'schema':2,'kind':'hard-accept'}
        return ae.propose_s07_fixture_hard_accept(f.registry,action,
            **inputs(f.registry,action,f.now),acceptance_context=f.context,
            acceptance_policy=f.policy,binding=f.binding)
    def advance(self,f):
        for index,proposal in enumerate(f.future_proposals):
            operation_id='fixture-future-'+str(index)
            f.fixture.store.commit(proposal,expected_head=f.fixture.store.read_current()['head'],operation_token=operation_id)
    def test_versioned_envelope_commits_replays_and_retries_exactly(self):
        with tempfile.TemporaryDirectory() as folder:
            f=post_activation_fixture(Path(folder));envelope=self.envelope(f)
            self.advance(f);base=f.fixture.store;head=base.read_current()['head']
            selected=AuthorityStore(base.root,allowed_parent=base.parent,protected_roots=base.protected,
                s07_contexts=[(envelope['proposal_digest'],f.context)])
            from trasporto import authority_store as module
            marker=(base.root/'authoritative-head').read_bytes()
            operation_id='s07-hard-accept'
            for fault in ('before:link:envelope','before:fsync:object-directory-envelope'):
                def fail_envelope(label):
                    if label==fault:raise OSError('injected envelope write failure')
                with patch.object(module,'_boundary',fail_envelope):
                    with self.assertRaises(StoreError):
                        selected.commit(envelope,expected_head=head,operation_token=operation_id)
                self.assertEqual((base.root/'authoritative-head').read_bytes(),marker)
            receipt=selected.commit(envelope,expected_head=head,operation_token=operation_id)
            record_path=base.root/'commits'/(selected.read_current()['head']['commit_digest']+'.json')
            self.assertLessEqual(record_path.stat().st_size,16384)
            record=json.loads(record_path.read_bytes())
            self.assertNotIn('s07_envelope',record)
            self.assertEqual(record['s07_envelope_digest'],envelope['proposal_digest'])
            envelope_path=base.root/'envelopes'/(envelope['proposal_digest']+'.json')
            self.assertEqual(envelope_path.read_bytes(),canonical(envelope)+b'\n')
            self.assertEqual(receipt['proposal_digest'],digest({k:v for k,v in envelope.items() if k!='proposal_digest'}))
            current=selected.read_current();self.assertEqual(current['registry']['events'][-1]['state']['phase'],'ACTIVE')
            self.assertEqual(selected.commit(envelope,expected_head=head,operation_token=operation_id),receipt)
            # A fresh store handle without the raw constructor context cannot
            # replay S07 from the serializable report or legacy True aggregate.
            unbound=AuthorityStore(base.root,allowed_parent=base.parent,protected_roots=base.protected)
            with self.assertRaises(StoreError):unbound.read_current()
            saved=envelope_path.read_bytes()
            envelope_path.unlink()
            with self.assertRaises(StoreError):selected.read_current()
            envelope_path.write_bytes(saved);envelope_path.chmod(0o600)
            altered=copy.deepcopy(envelope);altered['acceptance_report']['required_check_ids']=[]
            envelope_path.write_bytes(canonical(altered)+b'\n')
            with self.assertRaises(StoreError):selected.read_current()
            envelope_path.write_bytes(saved)
            self.assertEqual(selected.read_current()['receipt'],receipt)
    def test_missing_context_refused_before_marker_mutation(self):
        with tempfile.TemporaryDirectory() as folder:
            f=post_activation_fixture(Path(folder));envelope=self.envelope(f);self.advance(f)
            store=f.fixture.store;prior=store.read_current()['head']
            operation_id='missing-context'
            with self.assertRaises(StoreError):store.commit(envelope,expected_head=prior,operation_token=operation_id)
            self.assertEqual(store.read_current()['head'],prior)
    def test_report_or_legacy_aggregate_not_context(self):
        with tempfile.TemporaryDirectory() as folder:
            f=post_activation_fixture(Path(folder));envelope=self.envelope(f)
            with self.assertRaises(SafeError):ae.verify_proposal(envelope,s07_context=envelope['acceptance_report'])
            with self.assertRaises(SafeError):ae.verify_proposal(envelope)
    def test_tampered_policy_cannot_rehash_into_acceptance(self):
        with tempfile.TemporaryDirectory() as folder:
            f=post_activation_fixture(Path(folder));envelope=self.envelope(f)
            altered=copy.deepcopy(envelope);altered['acceptance_report']['required_check_ids']=[]
            altered['proposal_digest']=digest({k:v for k,v in altered.items() if k!='proposal_digest'})
            with self.assertRaises(SafeError):ae.verify_proposal(altered,s07_context=f.context)
