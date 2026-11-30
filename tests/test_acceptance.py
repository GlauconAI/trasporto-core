"""S07 authored tests. Execution deferred by the user; no live collectors."""
import copy
import datetime as dt
import pickle
import unittest
from trasporto import acceptance as ac
from trasporto.integrity import SafeError, digest

ZERO=dt.datetime(2030,1,1,tzinfo=dt.timezone.utc)
H='a'*64


def binding():
    return dict(registry_id='registry',operation='operation',source='source',target='target',
        parent_generation='1'*64,target_generation='2'*64,plan_digest=H,epoch=2,
        source_identity_digest='b'*64,host_identity_digest='c'*64,
        predecessor_snapshot_digest='d'*64,action_digest='e'*64)


def inventory():
    return {'schema':'trasporto-acceptance-inventory-v1','resources':[
        dict(category='source-writer',subject_id='gateway',host_id='source',required=True,producer_ids=['fixture'],max_age_seconds=172800),
        dict(category='rpc',subject_id='gateway',host_id='target',required=True,producer_ids=['fixture'],max_age_seconds=172800)]}


def policy(inv=None):
    inv=inventory() if inv is None else inv
    value=dict(schema='trasporto-acceptance-policy-v1',inventory_digest=digest(inv),
        requirements=ac.derive_required_checks(inv),hard_window_seconds=900,
        soft_window_seconds=86400,clock_skew_seconds=0,max_input_bytes=100000,
        max_records=100,max_checks=64,max_depth=32,max_work_units=10000,total_seconds=30)
    value['policy_digest']=digest(value)
    return value


def observations(pol,start=0,end=900,suffix='a'):
    out=[];bound=binding()
    for check in pol['requirements']:
        source=check['category']=='source-writer'
        result={'status':'pass','continuous':True}
        if source:result['count']=0
        out.append(dict(record_id=check['category']+suffix,check_id=check['check_id'],producer_id='fixture',
            host_id=check['host_id'],physical_identity_digest=bound['source_identity_digest' if source else 'host_identity_digest'],
            binding=bound,observed_from=(ZERO+dt.timedelta(seconds=start)).isoformat(),
            observed_until=(ZERO+dt.timedelta(seconds=end)).isoformat(),expires_at=(ZERO+dt.timedelta(days=4)).isoformat(),
            source_proof_digest=H,raw_result_digest=digest(result),result=result))
    return out


class ContinuousWindows(unittest.TestCase):
    def evaluate(self,rows,p=None,now=900):
        return ac.evaluate_continuous_windows(rows,p or policy(),binding=binding(),now=ZERO+dt.timedelta(seconds=now))
    def test_nine_hundred_seconds(self):
        result=self.evaluate(observations(policy()))
        self.assertTrue(result['hard_window_covered']);self.assertFalse(result['authenticated'])
        self.assertFalse(result['activation_allowed']);self.assertFalse(result['executed'])
    def test_899_not_complete(self):
        self.assertFalse(self.evaluate(observations(policy(),end=899))['hard_window_covered'])
    def test_positive_gap_never_bridged(self):
        p=policy();rows=observations(p,end=450)+observations(p,start=451,end=901,suffix='b')
        self.assertFalse(self.evaluate(rows,p,901)['hard_window_covered'])
    def test_touching_intervals_join(self):
        p=policy();rows=observations(p,end=450)+observations(p,start=450,end=900,suffix='b')
        self.assertTrue(self.evaluate(rows,p)['hard_window_covered'])
    def test_common_intersection_required(self):
        rows=observations(policy());rows[0]['observed_from']=(ZERO+dt.timedelta(seconds=1)).isoformat()
        self.assertFalse(self.evaluate(rows)['hard_window_covered'])
    def test_unknown_poison_not_hidden_by_pass(self):
        p=policy();rows=observations(p)+observations(p,start=300,end=400,suffix='b');rows[-1]['result']['status']='unknown'
        self.assertFalse(self.evaluate(rows,p)['hard_window_covered'])
    def test_noncontinuous_endpoints_refused(self):
        rows=observations(policy());rows[-1]['result']['continuous']=False
        self.assertFalse(self.evaluate(rows)['hard_window_covered'])
    def test_nonzero_source_refused(self):
        rows=observations(policy());next(r for r in rows if 'count' in r['result'])['result']['count']=1
        self.assertFalse(self.evaluate(rows)['hard_window_covered'])
    def test_unknown_writer_count_refused(self):
        rows=observations(policy());next(r for r in rows if 'count' in r['result'])['result']['count']=None
        with self.assertRaises(SafeError):self.evaluate(rows)
    def test_future_window(self):
        self.assertFalse(self.evaluate(observations(policy(),end=901))['hard_window_covered'])
    def test_duplicate_record(self):
        rows=observations(policy())
        with self.assertRaises(SafeError):self.evaluate(rows+[copy.deepcopy(rows[0])])
    def test_duplicate_interval_with_other_id(self):
        rows=observations(policy());other=copy.deepcopy(rows[0]);other['record_id']='other'
        with self.assertRaises(SafeError):self.evaluate(rows+[other])
    def test_wrong_generation(self):
        rows=observations(policy());rows[0]['binding']['target_generation']='9'*64
        with self.assertRaises(SafeError):self.evaluate(rows)
    def test_wrong_producer(self):
        rows=observations(policy());rows[0]['producer_id']='other'
        with self.assertRaises(SafeError):self.evaluate(rows)
    def test_boolean_count_not_integer(self):
        rows=observations(policy());next(r for r in rows if 'count' in r['result'])['result']['count']=False
        with self.assertRaises(SafeError):self.evaluate(rows)
    def test_soft_window_independent(self):
        p=policy();end=900+86400
        result=self.evaluate(observations(p,end=end),p,end)
        self.assertTrue(result['hard_window_covered']);self.assertTrue(result['soft_window_covered'])
        result=self.evaluate(observations(p,end=end-1),p,end-1)
        self.assertTrue(result['hard_window_covered']);self.assertFalse(result['soft_window_covered'])
    def test_inventory_addition_adds_check(self):
        old=inventory();new=copy.deepcopy(old);new['resources'].append(dict(category='channel',subject_id='chat',host_id='target',required=True,producer_ids=['fixture'],max_age_seconds=172800))
        self.assertEqual(len(ac.derive_required_checks(new)),len(ac.derive_required_checks(old))+1)
        self.assertFalse(self.evaluate(observations(policy(old)),policy(new))['hard_window_covered'])
    def test_unknown_inventory_category(self):
        inv=inventory();inv['resources'][0]['category']='anything'
        with self.assertRaises(SafeError):ac.derive_required_checks(inv)
    def test_serialized_report_not_context(self):
        with self.assertRaises(SafeError):ac.evaluate_acceptance({'hard_complete':True},policy(),binding=binding(),now=ZERO)
    def test_fake_backend_not_context(self):
        with self.assertRaises(SafeError):ac.FixtureAcceptanceContext(backend=object(),materialization_plan={},trusted_plan_digest=H,trusted_journal_head_digest=H,inventory=inventory(),selected_inventory_digest=digest(inventory()),observations=[],selected_observation_digests=[],binding=binding(),freeze_watermark_digest=H)
    def test_budget_depth(self):
        with self.assertRaises(SafeError):ac._raw([[[[]]]],depth=2)
    def test_floats_not_json_scalar(self):
        with self.assertRaises(SafeError):ac._raw({'count':float('nan')})


if __name__=='__main__':unittest.main()


class GeneratedContextChain(unittest.TestCase):
    def test_materialized_roots_and_raw_continuous_producer_join(self):
        import tempfile
        from pathlib import Path
        from s07_fixtures import post_activation_fixture
        with tempfile.TemporaryDirectory() as folder:
            f=post_activation_fixture(Path(folder))
            report=ac.evaluate_acceptance(f.context,f.policy,binding=f.binding,now=f.now)
            self.assertTrue(report['hard_complete']);self.assertFalse(report['soft_complete'])
            self.assertEqual(report['evidence_scope'],'fixture');self.assertFalse(report['activation_allowed'])
            with self.assertRaises(TypeError):pickle.dumps(f.context)
    def test_rehashed_result_not_independent_raw_producer(self):
        import tempfile
        from pathlib import Path
        from s07_fixtures import post_activation_fixture
        with tempfile.TemporaryDirectory() as folder:
            f=post_activation_fixture(Path(folder));f.raw[0]['raw_result']['status']='unknown'
            with self.assertRaises(SafeError):ac.evaluate_acceptance(f.context,f.policy,binding=f.binding,now=f.now)
    def test_authority_envelope_requires_raw_context_again(self):
        from trasporto.authority_events import verify_s07_fixture_proposal
        with self.assertRaises(SafeError):verify_s07_fixture_proposal({'schema':2},acceptance_context={'checks':True},now=ZERO)

    def test_retained_quarantine_drift_after_context_is_refused(self):
        import tempfile
        from pathlib import Path
        from s07_fixtures import post_activation_fixture
        with tempfile.TemporaryDirectory() as folder:
            f=post_activation_fixture(Path(folder),old_roots=True)
            self.assertTrue(ac.evaluate_acceptance(f.context,f.policy,binding=f.binding,now=f.now)['hard_complete'])
            q=next(r['quarantine_root'] for r in f.context.historical.plan['root_publications'] if r['quarantine_root'])
            (Path(q['path'])/'unique-memory.txt').write_bytes(b'changed retained data')
            with self.assertRaises(SafeError):ac.evaluate_acceptance(f.context,f.policy,binding=f.binding,now=f.now)
