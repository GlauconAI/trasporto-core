"""Authored S07 tests; not executed during implementation-first work."""
import copy
import datetime as dt
import unittest
from trasporto import operator as op
from trasporto.integrity import SafeError,digest
from test_acceptance import binding,ZERO,H


def tail_policy():
    return dict(schema='trasporto-tail-policy-v1',binding_digest=digest(binding()),freeze_watermark_digest=H,
        exceptions=[],max_changes=10,max_changed_bytes=100,max_elapsed_seconds=10,
        expires_at=(ZERO+dt.timedelta(days=1)).isoformat())


def listing(entries,seconds=0):
    return dict(schema='trasporto-tail-metadata-v1',binding_digest=digest(binding()),freeze_watermark_digest=H,
        observed_at=(ZERO+dt.timedelta(seconds=seconds)).isoformat(),entries=entries)


def entry(path='settings.json',sha=H):
    return dict(root_id='state',path=path,sha256=sha,mode=0o600,bytes=10)


class TailTests(unittest.TestCase):
    def compare(self,before,after,policy=None):
        return op.compare_tail_metadata(before,after,policy=policy or tail_policy(),binding=binding(),now=ZERO+dt.timedelta(seconds=10))
    def test_unchanged(self):
        result=self.compare(listing([entry()]),listing([entry()],1))
        self.assertFalse(result['recapture_required']);self.assertEqual(result['changes'],[])
    def test_new_path_requires_recapture(self):
        result=self.compare(listing([]),listing([entry()],1));self.assertTrue(result['recapture_required'])
        self.assertEqual(result['changes'][0]['path'],'state/settings.json')
    def test_exact_exception_accepts_only_bound_change(self):
        p=tail_policy();p['exceptions']=[dict(root_id='state',path='settings.json',allowed_changes=['added'],before_sha256=None,
            after_sha256=H,before_mode=None,after_mode=0o600,max_bytes=10,migration_purpose='migration-receipt')]
        result=self.compare(listing([]),listing([entry()],1),p);self.assertFalse(result['recapture_required'])
        result=self.compare(listing([]),listing([entry(sha='f'*64)],1),p);self.assertTrue(result['recapture_required'])
    def test_metadata_only_no_body(self):
        result=self.compare(listing([entry()]),listing([],1))
        self.assertEqual(set(result['changes'][0]),{'path','before_sha256','after_sha256','before_mode','after_mode','change'})
        self.assertFalse(result['executed'])
    def test_same_filename_in_different_roots_distinct(self):
        other=entry();other['root_id']='workspace'
        result=self.compare(listing([entry(),other]),listing([entry()],1))
        self.assertEqual(result['changes'][0]['path'],'workspace/settings.json')
    def test_path_traversal_refused(self):
        with self.assertRaises(SafeError):self.compare(listing([]),listing([entry('../key')],1))
    def test_duplicate_refused(self):
        with self.assertRaises(SafeError):self.compare(listing([]),listing([entry(),entry()],1))
    def test_unknown_body_refused(self):
        row=entry();row['body']='secret'
        with self.assertRaises(SafeError):self.compare(listing([]),listing([row],1))
    def test_changed_bytes_budget(self):
        p=tail_policy();p['max_changed_bytes']=1
        result=self.compare(listing([]),listing([entry()],1),p);self.assertTrue(result['recapture_required'])
    def test_watermark_drift(self):
        after=listing([entry()],1);after['freeze_watermark_digest']='e'*64
        with self.assertRaises(SafeError):self.compare(listing([]),after)
    def test_no_serialized_context_manual_bypass(self):
        with self.assertRaises(SafeError):op.make_manual_operator_plan({},capabilities={},policy={},context={'trusted':True},now=ZERO)
    def test_no_legacy_guard_is_s07_acceptance(self):
        from trasporto.acceptance import evaluate_acceptance
        with self.assertRaises(SafeError):evaluate_acceptance({'schema':2,'checks':{'ready':True}}, {},binding=binding(),now=ZERO)


if __name__=='__main__':unittest.main()


class TerminalTests(unittest.TestCase):
    def inputs(self):
        host=lambda side,role,counts:dict(host_id=binding()[side],role=role,writer_classes={'gateway':counts},observation_digest=H,status='verified')
        return dict(schema='trasporto-terminal-inputs-v1',outcome='success',binding=binding(),
            source=host('source','RELEASED',0),target=host('target','ACTIVE_WRITER',1),remaining_permits=[],
            partial_resources=[],key_copies=[],keep_awake=[],cleanup=[],owner='operator')
    def policy(self):
        return dict(schema='trasporto-terminal-policy-v1',binding_digest=digest(binding()),writer_classes=['gateway'],owner='operator',expires_at=(ZERO+dt.timedelta(days=1)).isoformat())
    def test_hashes_without_context_cannot_attest_success(self):
        receipt=op.make_terminal_receipt(self.inputs(),policy=self.policy(),now=ZERO)
        self.assertEqual(receipt['outcome'],'blocked');self.assertIn('terminal-raw-proof-context-required',receipt['blockers'])
        self.assertEqual(set(receipt['next_action']),{'kind','owner','required_receipt_kind'})
    def test_unknown_is_not_zero(self):
        inputs=self.inputs();inputs['source']['writer_classes']['gateway']=None
        result=op.make_terminal_receipt(inputs,policy=self.policy(),now=ZERO)
        self.assertIn('source-unknown',result['blockers'])
        self.assertIsNone(result['source']['writer_classes']['gateway'])
    def test_residual_key_not_silently_discarded(self):
        inputs=self.inputs();inputs['key_copies']=[dict(resource_id='copied-key',path='/fixture/copied-key',physical_identity_digest=H,content_digest=H,ownership_receipt_digest=H,state='retained')]
        result=op.make_terminal_receipt(inputs,policy=self.policy(),now=ZERO)
        self.assertIn('residual-key_copies:copied-key',result['blockers'])
        self.assertFalse(result['executed'])
    def test_process_start_identity_required(self):
        inputs=self.inputs();inputs['keep_awake']=[dict(process_group_id='fixture-process',ownership_receipt_digest=H,state='stopped')]
        with self.assertRaises(SafeError):op.make_terminal_receipt(inputs,policy=self.policy(),now=ZERO)
    def test_boolean_writer_count_refused(self):
        inputs=self.inputs();inputs['target']['writer_classes']['gateway']=True
        with self.assertRaises(SafeError):op.make_terminal_receipt(inputs,policy=self.policy(),now=ZERO)


class FixtureTerminalSuccess(unittest.TestCase):
    def test_selected_complete_raw_fixture_can_report_success_only_fixture(self):
        import tempfile
        from pathlib import Path
        from s07_fixtures import post_activation_fixture
        from authority_store_fixtures import propose,checkpoint
        with tempfile.TemporaryDirectory() as folder:
            f=post_activation_fixture(Path(folder))
            registry=propose(f.registry,{'schema':2,'kind':'hard-accept'},f.now)['registry']
            state=registry['events'][-1]['state'];counts=f.backend.requirements['target_class_counts']
            from trasporto.authority_events import registry_data
            active_permit=registry_data(registry)[2]['permit']
            facts=dict(schema='trasporto-terminal-inputs-v1',outcome='success',binding=f.binding,
                source=dict(host_id=f.binding['source'],role='RELEASED',writer_classes={k:0 for k in counts},observation_digest=H,status='verified'),
                target=dict(host_id=f.binding['target'],role='ACTIVE_WRITER',writer_classes=copy.deepcopy(counts),observation_digest=H,status='verified'),
                remaining_permits=[dict(permit_digest=state['active_permit_digest'],host_id=f.binding['target'],epoch=state['epoch'],state='current',
                    expires_at=active_permit['expires_at'],evidence_digest=H)],partial_resources=[],key_copies=[],keep_awake=[],cleanup=[],owner='operator')
            pol=dict(schema='trasporto-terminal-policy-v1',binding_digest=digest(f.binding),writer_classes=list(counts),owner='operator',expires_at=(f.now+dt.timedelta(seconds=200)).isoformat())
            ctx=op.TerminalFixtureContext(reader=lambda:copy.deepcopy(facts),registry_reader=lambda:copy.deepcopy(registry),
                selected_inputs_digest=digest(facts),trusted_checkpoint=checkpoint(registry),resource_ids=[],acceptance_context=f.context,acceptance_policy=f.policy)
            # Independent selection does not excuse omissions from authority.
            for omission in ('permit','writer','permit-expiry','permit-state'):
                selected=copy.deepcopy(facts);selected_policy=copy.deepcopy(pol)
                if omission=='permit':selected['remaining_permits']=[]
                elif omission=='permit-expiry':selected['remaining_permits'][0]['expires_at']=(f.now+dt.timedelta(seconds=99)).isoformat()
                elif omission=='permit-state':selected['remaining_permits'][0]['state']='expired'
                else:
                    missing=next(iter(counts))
                    for side in ('source','target'):selected[side]['writer_classes'].pop(missing)
                    selected_policy['writer_classes'].remove(missing)
                missing_ctx=op.TerminalFixtureContext(reader=lambda:copy.deepcopy(selected),registry_reader=lambda:copy.deepcopy(registry),
                    selected_inputs_digest=digest(selected),trusted_checkpoint=checkpoint(registry),resource_ids=[],acceptance_context=f.context,acceptance_policy=f.policy)
                with self.subTest(omission=omission),self.assertRaises(SafeError):
                    op.make_terminal_receipt(selected,policy=selected_policy,now=f.now,context=missing_ctx)
            receipt=op.make_terminal_receipt(facts,policy=pol,now=f.now,context=ctx)
            self.assertEqual(receipt['outcome'],'success');self.assertEqual(receipt['evidence_scope'],'fixture')
            self.assertFalse(receipt['activation_allowed']);self.assertEqual(receipt['next_action']['kind'],'observe-soft-window')
            facts['cleanup'].append(dict(resource_id='inserted',path='/fixture/unknown',physical_identity_digest=H,content_digest=H,ownership_receipt_digest=H,state='removed'))
            with self.assertRaises(SafeError):op.make_terminal_receipt(facts,policy=pol,now=f.now,context=ctx)
