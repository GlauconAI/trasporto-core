import copy
import datetime as dt
import importlib.util
import unittest
from trasporto.integrity import SafeError,digest
from authority_store_fixtures import no_discovery,stamp,NOW
from operator_fixtures import case,record_for,seal

class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('trasporto.operator'),'missing pure operator module')
        from trasporto import operator
        self.o=operator;self.c=case()
    def plan(self,c=None):
        c=c or self.c
        return self.o.make_operator_plan(c['inputs'],capabilities=c['capabilities'],policy=c['policy'])
    def request(self,p=None,**changes):
        p=p or self.plan();c=self.c
        return self.o.make_guard_request(p,trusted_plan_digest=digest(p),challenge=c['challenge'],
            requested_at=changes.get('requested_at',c['requested_at']),expires_at=changes.get('expires_at',c['expires_at']))
    def test_plan_request_pure_exact_and_no_execution(self):
        c=self.c;original=copy.deepcopy(c)
        with no_discovery():
            p=self.plan();self.assertEqual(self.o.verify_operator_plan(p,trusted_plan_digest=digest(p)),p)
            q=self.request(p)
        self.assertEqual(c,original)
        self.assertEqual(q['operator_plan_digest'],p['operator_plan_digest'])
        self.assertEqual(q['operation_id'],c['inputs']['launch_request']['operation'])
        self.assertEqual(p['wrapper_argv'],['/opt/fixture/guard',*c['inputs']['launch_request']['argv']])
        self.assertEqual({k:p[k] for k in self.o.LIMITS},self.o.LIMITS)
    def test_unknown_fields_schemas_and_summary_inputs_refuse(self):
        for key in ('inputs','capabilities','policy'):
            for change in ({'passed':True},{'trusted':True},{'schema':True},{'schema':'unknown'}):
                c=copy.deepcopy(self.c);c[key].update(change)
                with self.subTest(key=key,change=change),self.assertRaises(SafeError):self.plan(c)
    def test_each_plan_binding_mutation_refuses(self):
        mutations=[lambda c:c['inputs']['identity'].update(identity_digest='f'*64),
          lambda c:c['inputs']['launch_request'].update(host_identity_digest='f'*64),
          lambda c:c['inputs']['launch_request']['argv'].append('extra'),
          lambda c:c['inputs']['launch_request']['argv'].__setitem__(1,'/opt/fixture/other'),
          lambda c:c['inputs']['service']['program_arguments'].__setitem__(0,'/opt/fixture/other'),
          lambda c:c['inputs']['expected_checkpoint'].update(epoch=True),
          lambda c:c['inputs'].update(permit_digest='f'*64),
          lambda c:c['inputs']['tools'].append(copy.deepcopy(c['inputs']['tools'][0])),
          lambda c:c['capabilities'].update(official_version='unknown'),
          lambda c:c['capabilities'].update(validator_tool_id='node'),
          lambda c:c['capabilities'].update(lifecycle_execution=True)]
        for mutate in mutations:
            c=copy.deepcopy(self.c);mutate(c)
            with self.subTest(mutate=mutate),self.assertRaises(SafeError):self.plan(c)
    def test_service_loader_paths_require_hashed_tools(self):
        c=copy.deepcopy(self.c);prefix=['/opt/fixture/loader','/opt/fixture/environment']
        c['capabilities']['service_prefix_argv']=prefix
        c['inputs']['service']['program_arguments']=prefix+c['inputs']['service']['program_arguments']
        c['policy']['capabilities_digest']=digest(c['capabilities']);seal(c['policy'],'policy_digest')
        with self.assertRaises(SafeError):self.plan(c)
        for name in ('loader','environment'):
            c['inputs']['tools'].append({'id':name,'path':'/opt/fixture/'+name,'sha256':digest(name)})
            c['capabilities']['required_tool_ids'].append(name)
        c['policy']['capabilities_digest']=digest(c['capabilities']);seal(c['policy'],'policy_digest')
        self.assertEqual(self.plan(c)['inputs']['service']['program_arguments'],c['inputs']['service']['program_arguments'])

    def test_external_plan_digest_and_recomputation(self):
        p=self.plan()
        with self.assertRaises(SafeError):self.o.verify_operator_plan(p,trusted_plan_digest='f'*64)
        for change in ({'kind':'execute'},{'wrapper_argv':['/bin/sh']},{'executed':True}):
            q=copy.deepcopy(p);q.update(change);seal(q,'operator_plan_digest')
            with self.subTest(change=change),self.assertRaises(SafeError):self.o.verify_operator_plan(q,trusted_plan_digest=digest(q))
    def test_request_time_and_type_bounds(self):
        for a,b in [(stamp(),stamp()),(stamp(),stamp(NOW+dt.timedelta(seconds=61))),
                    ('2030-01-01T12:00:00',self.c['expires_at']),(True,self.c['expires_at'])]:
            with self.subTest(a=a,b=b),self.assertRaises(SafeError):self.request(requested_at=a,expires_at=b)
    def test_bounded_builtin_only_inputs(self):
        for value in (True,1.0,{'passed':True},[],None):
            with self.subTest(value=value),self.assertRaises(SafeError):self.o.make_operator_plan(value,capabilities=self.c['capabilities'],policy=self.c['policy'])
        for key,value in [('max_request_seconds',True),('max_probe_age_seconds',0),('clock_skew_seconds',1)]:
            c=copy.deepcopy(self.c);c['policy'][key]=value;seal(c['policy'],'policy_digest')
            with self.assertRaises(SafeError):self.plan(c)
        c=copy.deepcopy(self.c);c['inputs']['launch_request']['argv']=['x'*65537]
        with self.assertRaises(SafeError):self.plan(c)
        cyclic={};cyclic['x']=cyclic
        with self.assertRaises(SafeError):self.o.make_operator_plan(cyclic,capabilities=self.c['capabilities'],policy=self.c['policy'])

class GuardTests(unittest.TestCase):
    setUp=OperatorTests.setUp
    plan=OperatorTests.plan
    request=OperatorTests.request
    def guard(self,*,c=None,p=None,q=None,r=None,observation=None,now=None):
        c=c or self.c;p=p or self.plan(c);q=q or self.request(p);r=r or record_for(q,p)
        self.assertTrue(callable(getattr(self.o,'evaluate_guard',None)),'missing raw guard evaluation')
        return self.o.evaluate_guard(c['registry'],c['permit'],q,r,observation or c['observation'],plan=p,
            trusted_plan_digest=digest(p),permit_policy=c['permit_policy'],now=now or c['now'])
    def test_raw_success_is_pure_unauthenticated(self):
        c=copy.deepcopy(self.c);p=self.plan();q=self.request(p);r=record_for(q,p)
        with no_discovery():report=self.guard(p=p,q=q,r=r)
        self.assertEqual(self.c,c);self.assertIs(report['structurally_admissible'],True)
        for k in self.o.LIMITS:self.assertIs(report[k],False)
    def test_each_control_binding_and_injected_summary_refuses(self):
        p=self.plan();q=self.request(p)
        changes=[{'challenge':'f'*64},{'operation_id':'other'},{'target_identity_digest':'f'*64},
                 {'authority_peer':'unknown'},{'passed':True},{'authenticated_transport':True},
                 {'checkpoint':{**p['inputs']['expected_checkpoint'],'head_hash':'f'*64}},
                 {'checkpoint':{**p['inputs']['expected_checkpoint'],'sequence':True}}]
        for change in changes:
            r=record_for(q,p);r.update(change)
            with self.subTest(change=change),self.assertRaises(SafeError):self.guard(p=p,q=q,r=r)
    def test_expiry_and_freshness_boundaries(self):
        p=self.plan();q=self.request(p);r=record_for(q,p)
        for now in (NOW+dt.timedelta(seconds=60),NOW-dt.timedelta(microseconds=1),NOW.replace(tzinfo=None)):
            with self.subTest(now=now),self.assertRaises(SafeError):self.guard(p=p,q=q,r=r,now=now)
        for time in (stamp(NOW+dt.timedelta(seconds=1)),stamp(NOW-dt.timedelta(microseconds=1)),'2030-01-01T12:00:00Z'):
            bad=copy.deepcopy(r);bad['observed_at']=time
            with self.subTest(time=time),self.assertRaises(SafeError):self.guard(p=p,q=q,r=bad)
        self.assertTrue(self.guard(p=p,q=q,r=r,now=NOW+dt.timedelta(seconds=30))['structurally_admissible'])
        with self.assertRaises(SafeError):self.guard(p=p,q=q,r=r,now=NOW+dt.timedelta(seconds=30,microseconds=1))
    def test_observed_identity_package_tools_version_and_service_refuse(self):
        mutations=[lambda x:x['identity'].update(home_digest='f'*64),lambda x:x['package'].update(artifact_sha256='f'*64),
                   lambda x:x['tools'][0].update(sha256='f'*64),lambda x:x['tools'][1].update(path='/opt/wrong'),
                   lambda x:x['service']['program_arguments'].append('extra'),lambda x:x['service'].update(environment_digest='f'*64),
                   lambda x:x['service'].update(working_directory='/opt/other'),lambda x:x.update(official_version='unknown'),
                   lambda x:x.update(passed=True),lambda x:x.update(observed_at=stamp(NOW+dt.timedelta(seconds=1)))]
        for mutate in mutations:
            observation=copy.deepcopy(self.c['observation']);mutate(observation);seal(observation,'observation_digest')
            with self.subTest(mutate=mutate),self.assertRaises(SafeError):self.guard(observation=observation)
    def test_all_raw_positions_reject_reports(self):
        p=self.plan();q=self.request(p);r=record_for(q,p)
        self.assertTrue(callable(getattr(self.o,'evaluate_guard',None)),'missing raw guard evaluation')
        args=[self.c['registry'],self.c['permit'],q,r,self.c['observation']]
        for index in range(5):
            for summary in ({'passed':True},{'structurally_admissible':True,'trusted':True},True,[]):
                values=copy.deepcopy(args);values[index]=summary
                with self.subTest(index=index,summary=summary),self.assertRaises(SafeError):
                    self.o.evaluate_guard(*values,plan=p,trusted_plan_digest=digest(p),permit_policy=self.c['permit_policy'],now=NOW)
    def test_writer_unknown_present_missing_and_stale_refuse(self):
        for kind in ('source-writers','target-writers'):
            for change in ('present','class','old','missing'):
                observation=copy.deepcopy(self.c['observation']);record=next(x for x in observation['writer_evidence'] if x['kind']==kind)
                if change=='present':record['result']={'writer_count':1,'classes':{'process':1,'scheduled':3}}
                elif change=='class':record['result']['classes'].pop('process')
                elif change=='old':record['observed_from']=stamp(NOW-dt.timedelta(seconds=1))
                else:observation['writer_evidence'].remove(record)
                seal(record,'evidence_digest');seal(observation,'observation_digest')
                with self.subTest(kind=kind,change=change),self.assertRaises(SafeError):self.guard(observation=observation)
    def test_permit_authorization_and_schema_mismatch_refuse(self):
        for key,value in [('authorization_digest','f'*64),('permit_digest','f'*64),('schema',1)]:
            c=copy.deepcopy(self.c);c['permit'][key]=value
            with self.subTest(key=key),self.assertRaises(SafeError):self.guard(c=c)
    def test_stale_and_revoked_registry_refuse_even_with_recomputed_hash(self):
        import authority_store_fixtures as f
        p=self.plan();q=self.request(p);c=copy.deepcopy(self.c)
        proposal=f.propose(c['registry'],{'schema':2,'kind':'revoke','permit_digest':c['permit']['permit_digest'],'reason':'operator'})
        r=record_for(q,p,checkpoint=f.checkpoint(proposal['registry']))
        with self.assertRaises(SafeError):self.guard(p=p,q=q,r=r)
        c['registry']=proposal['registry']
        with self.assertRaises(SafeError):self.guard(c=c,p=p,q=q)

if __name__=='__main__':unittest.main()
