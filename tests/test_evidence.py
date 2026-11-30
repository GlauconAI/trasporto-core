import copy
import datetime as dt
import importlib.util
import unittest
from unittest.mock import patch
from trasporto.integrity import SafeError, digest
from authority_store_fixtures import NOW, binding, evidence, requirements, seal, stamp

class Evidence(unittest.TestCase):
    def api(self):
        self.assertIsNotNone(importlib.util.find_spec('trasporto.evidence'), 'missing pure evidence API')
        from trasporto.evidence import verify_evidence_set
        return verify_evidence_set

    def test_valid_zero_one_classes_and_deterministic_order(self):
        fn=self.api(); b=binding(); req=requirements(['source-writers','target-writers'])
        records=[evidence('source-writers',b),evidence('target-writers',b,target_count=1)]
        before=copy.deepcopy(records)
        a=fn(records,req,binding=b,now=NOW); c=fn(records[::-1],req,binding=b,now=NOW)
        self.assertEqual(a,c); self.assertEqual(before,records)
        self.assertEqual(a['evidence_set_digest'],digest(sorted(records,key=lambda r:r['kind'])))
        for flag in ('executed','runtime_observed','distributed_fence','production_authorization','production_adoption_ready'):
            self.assertIs(a[flag],False)

    def test_complete_classes_exact_types_and_binding(self):
        fn=self.api(); b=binding(); req=requirements(['source-writers']); good=evidence('source-writers',b)
        mutations=[lambda x:x['result']['classes'].pop('scheduled'),
                   lambda x:x['result']['classes'].update(scheduled=1),
                   lambda x:x['result'].update(writer_count=False),
                   lambda x:x.update(producer='unknown'),lambda x:x.update(host='host-b'),
                   lambda x:x.update(physical_identity_digest=digest('wrong')),
                   lambda x:x.update(trusted=True)]
        for key,value in b.items():
            mutations.append(lambda x,k=key,v=value:x['binding'].__setitem__(k, v+1 if type(v) is int else digest('wrong') if len(v)==64 else 'changed'))
        for i,mut in enumerate(mutations):
            bad=copy.deepcopy(good);mut(bad);seal(bad,'evidence_digest')
            with self.subTest(case=i),self.assertRaises(SafeError):fn([bad],req,binding=b,now=NOW)
        for records in ([],[good,good],[dict(good,kind='unknown')]):
            with self.subTest(records=len(records)),self.assertRaises(SafeError):fn(records,req,binding=b,now=NOW)

    def test_time_windows_freshness_and_hashes(self):
        fn=self.api();b=binding();req=requirements(['source-writers']);good=evidence('source-writers',b)
        changes=[('observed_until',stamp(NOW+dt.timedelta(microseconds=1))),
                 ('observed_from',stamp(NOW+dt.timedelta(seconds=1))),
                 ('observed_until','2030-01-01T12:00:00'),('observed_until','2030-01-01T13:00:00+01:00'),
                 ('evidence_digest',digest('wrong'))]
        for key,v in changes:
            bad=copy.deepcopy(good);bad[key]=v
            if key!='evidence_digest':seal(bad,'evidence_digest')
            with self.subTest(field=key,value=v),self.assertRaises(SafeError):fn([bad],req,binding=b,now=NOW)
        old=evidence('source-writers',b,now=NOW-dt.timedelta(seconds=300))
        fn([old],req,binding=b,now=NOW)
        with self.assertRaises(SafeError):fn([old],req,binding=b,now=NOW+dt.timedelta(microseconds=1))
        with self.assertRaises(SafeError):fn([good],req,binding=b,now=NOW.replace(tzinfo=None))

    def test_hard_window_and_policy_refusals(self):
        fn=self.api();b=binding();req=requirements(['hard-acceptance','source-writers'])
        good=[evidence(k,b) for k in ('hard-acceptance','source-writers')]; fn(good,req,binding=b,now=NOW)
        for mut in (lambda r:r['rules'][0].update(kind='unknown'),lambda r:r['rules'][0].update(max_age_seconds=True),
                    lambda r:r['writer_classes'].append('process'),lambda r:r['target_class_counts'].update(process=0,scheduled=0)):
            bad=copy.deepcopy(req);mut(bad);seal(bad,'requirements_digest')
            with self.assertRaises(SafeError):fn(good,bad,binding=b,now=NOW)
        bad=copy.deepcopy(good);bad[1]['observed_from']=stamp(NOW-dt.timedelta(seconds=59));seal(bad[1],'evidence_digest')
        with self.assertRaises(SafeError):fn(bad,req,binding=b,now=NOW)
        bad=copy.deepcopy(good);bad[0]['result']['checks']['data']=1;seal(bad[0],'evidence_digest')
        with self.assertRaises(SafeError):fn(bad,req,binding=b,now=NOW)
        fn([],requirements([]),binding=None,now=NOW)
        with self.assertRaises(SafeError):fn(good,req,binding=None,now=NOW)

    def test_complexity_and_no_io(self):
        fn=self.api(); b=binding(); req=requirements(['source-writers']); good=evidence('source-writers',b)
        cyclic=[];cyclic.append(cyclic)
        for bad in (cyclic,[float('nan')],['x'*(8*1024*1024+1)], [good]*6):
            with self.assertRaises(SafeError):fn(bad,req,binding=b,now=NOW)
        with patch('builtins.open',side_effect=AssertionError('I/O')),patch('socket.socket',side_effect=AssertionError('network')),patch('time.time',side_effect=AssertionError('clock')):
            fn([good],req,binding=b,now=NOW)

    def test_exact_required_sets_counts_and_policy_boundaries(self):
        fn=self.api();b=binding();req=requirements(['target-writers']);good=evidence('target-writers',b,target_count=1)
        mutations=[lambda x:x['result'].update(writer_count=2),lambda x:x['result'].update(writer_count=0),
                   lambda x:x['result']['classes'].update(scheduled=True),lambda x:x['result']['classes'].update(process=-1),
                   lambda x:x['result']['classes'].update(process=1000001),lambda x:x['result']['classes'].update(extra=0),
                   lambda x:x.update(schema=True),lambda x:x.update(raw_result_digest='F'*64),
                   lambda x:x.update(kind='source-writers'),lambda x:x['binding'].update(epoch=2**63)]
        for index,mut in enumerate(mutations):
            bad=copy.deepcopy(good);mut(bad);seal(bad,'evidence_digest')
            with self.subTest(record=index),self.assertRaises(SafeError):fn([bad],req,binding=b,now=NOW)
        mutations=[lambda r:r['rules'].append(copy.deepcopy(r['rules'][0])),
                   lambda r:r['rules'][0]['producers'].append('probe'),lambda r:r['target_class_counts'].pop('process'),
                   lambda r:r.update(schema=True),lambda r:r['rules'][0].update(max_age_seconds=0),
                   lambda r:r['rules'][0].update(max_age_seconds=86401),lambda r:r['rules'][0].update(min_observation_seconds=86401),
                   lambda r:r['rules'][0].update(max_age_seconds=1.0),lambda r:r.update(requirements_digest=digest('altered'))]
        for index,mut in enumerate(mutations):
            bad=copy.deepcopy(req);mut(bad)
            if index!=len(mutations)-1:seal(bad,'requirements_digest')
            with self.subTest(requirement=index),self.assertRaises(SafeError):fn([good],bad,binding=b,now=NOW)

    def test_common_interval_disjoint_minimum_and_all_hard_check_keys(self):
        fn=self.api();b=binding();req=requirements(['hard-acceptance','source-writers'])
        records=[evidence('hard-acceptance',b),evidence('source-writers',b,now=NOW-dt.timedelta(seconds=61))]
        with self.assertRaises(SafeError):fn(records,req,binding=b,now=NOW)
        for mutation in (lambda x:x['result']['checks'].pop('data'),lambda x:x['result']['checks'].update(extra=True)):
            bad=evidence('hard-acceptance',b);mutation(bad);seal(bad,'evidence_digest')
            with self.assertRaises(SafeError):fn([bad,evidence('source-writers',b)],req,binding=b,now=NOW)

    def test_builtin_types_complexity_nodes_and_producer_fields(self):
        fn=self.api();b=binding();req=requirements([])
        class Custom(dict):pass
        for value in (Custom(), {1:'value'}, [None]*100001):
            with self.assertRaises(SafeError):fn(value,req,binding=None,now=NOW)
        nested=None
        for _ in range(33):nested=[nested]
        with self.assertRaises(SafeError):fn(nested,req,binding=None,now=NOW)
