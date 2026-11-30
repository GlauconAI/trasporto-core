import copy
import datetime as dt
import importlib.util
import unittest
from unittest.mock import patch
from trasporto.integrity import SafeError, digest
from authority_store_fixtures import NOW, history, propose, operation, initial_state, inputs, stamp, seal, checkpoint

class Events(unittest.TestCase):
    def api(self):
        self.assertIsNotNone(importlib.util.find_spec('trasporto.authority_events'), 'missing pure event API')
        from trasporto.authority_events import propose_event, verify_proposal
        return propose_event, verify_proposal

    def test_normal_route_and_digest_dependency_order(self):
        _,verify=self.api();steps=history('ACTIVE')
        self.assertEqual([p['registry']['events'][-1]['state']['phase'] for p in steps],
                         ['ACTIVE','FREEZING','RELEASED','PERMIT_ISSUED','VERIFYING','ACTIVE'])
        for p in steps: self.assertTrue(verify(p)['proposal_valid'])
        self.assertEqual(steps[2]['registry']['events'][-1]['state']['operation']['release_digest'],digest(steps[2]['evidence']))
        permit=steps[3]['permit'];self.assertEqual(permit['predecessor_snapshot_digest'],steps[2]['registry']['registry_digest'])
        self.assertNotIn('snapshot_digest',permit)
        self.assertIsNone(steps[3]['event']['state']['active_host'])
        self.assertEqual(steps[4]['event']['state']['active_host'],'host-b')

    def test_freeze_target_role_acceptance_and_refusal(self):
        self.api()
        for role in ('PREPARED_OFFLINE','HIBERNATED_STANDBY','RELEASED','RECOVERY_TARGET'):
            with self.subTest(role=role):self.assertEqual(history('FREEZING',role)[-1]['event']['state']['phase'],'FREEZING')
        for role in ('UNKNOWN','RETIRED','ACTIVE_WRITER'):
            with self.subTest(role=role),self.assertRaises(SafeError):history('FREEZING',role)

    def test_authorization_policy_evidence_and_action_binding(self):
        fn,_=self.api();reg=history('GENESIS')[-1]['registry'];action={'schema':2,'kind':'freeze','operation':operation()}
        good=inputs(reg,action)
        for field in ('registry_id','operation','epoch','predecessor_snapshot_digest','action_digest','evidence_set_digest','policy_digest','principal'):
            bad=copy.deepcopy(good);old=bad['authorization'][field]
            bad['authorization'][field]=old+1 if type(old) is int else 'wrong'
            seal(bad['authorization'],'authorization_digest')
            with self.subTest(field=field),self.assertRaises(SafeError):fn(reg,action,**bad)
        for kind in ('environment','prestage'):
            bad=copy.deepcopy(good);bad['evidence']=[x for x in bad['evidence'] if x['kind']!=kind]
            bad['authorization']['evidence_set_digest']=digest(bad['evidence']);seal(bad['authorization'],'authorization_digest')
            with self.subTest(missing=kind),self.assertRaises(SafeError):fn(reg,action,**bad)
        bad=copy.deepcopy(good);bad['policy']['trusted_checkpoint']['snapshot_digest']=digest('wrong');seal(bad['policy'],'policy_digest')
        with self.assertRaises(SafeError):fn(reg,action,**bad)

    def test_renew_each_phase_and_preserve_bindings(self):
        self.api()
        for phase in ('PERMIT_ISSUED','VERIFYING','ACTIVE'):
            reg=history(phase)[-1]['registry'];old=copy.deepcopy(reg['events'][-1]['state'])
            action={'schema':2,'kind':'renew','issued_at':stamp(NOW+dt.timedelta(seconds=1)),
                    'expires_at':stamp(NOW+dt.timedelta(seconds=500))}
            p=propose(reg,action,NOW+dt.timedelta(seconds=1));new=p['event']['state']
            self.assertEqual({k:v for k,v in old.items() if k!='active_permit_digest'},
                             {k:v for k,v in new.items() if k!='active_permit_digest'})
            self.assertNotEqual(old['active_permit_digest'],new['active_permit_digest'])
            self.assertEqual(p['permit']['authorization_digest'],p['authorization']['authorization_digest'])
        reg=history('PERMIT_ISSUED')[-1]['registry']
        late=NOW+dt.timedelta(seconds=400)
        p=propose(reg,{'schema':2,'kind':'renew','issued_at':stamp(late),'expires_at':stamp(late+dt.timedelta(seconds=100))},late)
        self.assertTrue(p['permit'])
        for expiry in (NOW+dt.timedelta(seconds=300),NOW+dt.timedelta(seconds=299)):
            with self.assertRaises(SafeError):propose(reg,{'schema':2,'kind':'renew','issued_at':stamp(),'expires_at':stamp(expiry)})

    def test_revoke_preserves_writer_facts_and_rejects_no_permit(self):
        self.api()
        for phase in ('PERMIT_ISSUED','VERIFYING','ACTIVE'):
            reg=history(phase)[-1]['registry'];old=copy.deepcopy(reg['events'][-1]['state'])
            action={'schema':2,'kind':'revoke','permit_digest':old['active_permit_digest'],'reason':'operator-request'}
            p=propose(reg,action);new=p['event']['state']
            self.assertEqual(new['phase'],'ROLLBACK_REQUIRED');self.assertIsNone(new['active_permit_digest'])
            self.assertEqual({k:v for k,v in old.items() if k not in ('phase','active_permit_digest')},
                             {k:v for k,v in new.items() if k not in ('phase','active_permit_digest')})
            with self.assertRaises(SafeError):propose(p['registry'],action)
        reg=history('VERIFYING')[-1]['registry'];failed=propose(reg,{'schema':2,'kind':'fail','reason':'unknown'})['registry']
        propose(failed,{'schema':2,'kind':'revoke','permit_digest':reg['events'][-1]['state']['active_permit_digest'],'reason':'stop-new-launch'})
        with self.assertRaises(SafeError):propose(history('RELEASED')[-1]['registry'],{'schema':2,'kind':'revoke','permit_digest':digest('none'),'reason':'bad'})

    def test_failure_and_unsupported_recovery(self):
        self.api()
        for phase in ('GENESIS','FREEZING','RELEASED','PERMIT_ISSUED','VERIFYING','ACTIVE'):
            reg=history(phase)[-1]['registry'];p=propose(reg,{'schema':2,'kind':'fail','reason':'unknown'})
            self.assertEqual({k:v for k,v in p['event']['state'].items() if k!='phase'},
                             {k:v for k,v in reg['events'][-1]['state'].items() if k!='phase'})
            with self.assertRaises(SafeError):propose(p['registry'],{'schema':2,'kind':'fail','reason':'again'})
            with self.assertRaises(SafeError):propose(p['registry'],{'schema':2,'kind':'recover'})

    def test_proposal_tamper_and_pure_input_immutability(self):
        fn,verify=self.api();p=history('PERMIT_ISSUED')[-1]
        for key in ('predecessor','event','registry','permit','authorization','evidence','policy','admitted_at','executed','proposal_digest'):
            bad=copy.deepcopy(p);bad[key]=None
            with self.subTest(field=key),self.assertRaises(SafeError):verify(bad)
        reg=history('GENESIS')[-1]['registry'];action={'schema':2,'kind':'freeze','operation':operation()};args=inputs(reg,action)
        before=copy.deepcopy((reg,action,args))
        with patch('builtins.open',side_effect=AssertionError('I/O')),patch('socket.socket',side_effect=AssertionError('network')),patch('time.time',side_effect=AssertionError('clock')):
            fn(reg,action,**args)
        self.assertEqual(before,(reg,action,args))

    def test_structural_type_confusion_and_unknown_action_are_safe_errors(self):
        fn,_=self.api(); reg=history('GENESIS')[-1]['registry']
        for key in ('id','source','target'):
            action={'schema':2,'kind':'freeze','operation':operation()};action['operation'][key]=[]
            with self.subTest(key=key),self.assertRaises(SafeError):fn(reg,action,**inputs(reg,{'schema':2,'kind':'freeze','operation':operation()}))
        from trasporto.authority_events import registry_data
        bad=copy.deepcopy(reg);bad['events'][0]['state']['epoch']=True
        e=bad['events'][0];e['event_hash']=digest({'registry_id':bad['registry_id'],**{k:v for k,v in e.items() if k!='event_hash'}});seal(bad,'registry_digest')
        with self.assertRaises(SafeError):registry_data(bad)

    def test_existing_authority_apis_schema_two_current_and_launch(self):
        from trasporto.authority import verify_registry,verify_successor,verify_permit,evaluate_launch
        self.api();steps=history();p=steps[-1];reg=p['registry'];permit=p['permit'];cp=checkpoint(reg)
        report=verify_registry(reg,trusted_checkpoint=cp);self.assertTrue(report['current_snapshot_trusted'])
        earlier=steps[-2]['registry'];oldcp=checkpoint(earlier)
        self.assertFalse(verify_registry(reg,trusted_checkpoint=oldcp)['current_snapshot_trusted'])
        self.assertFalse(verify_successor(earlier,reg,trusted_previous_digest=earlier['registry_digest'])['current_snapshot_trusted'])
        policy=p['policy']['permit_policy'];verify_permit(permit,registry=reg,trusted_checkpoint=cp,policy=policy,now=NOW)
        req={k:permit[k] for k in ('registry_id','operation','generation','plan_digest','host','host_identity_digest','executable','executable_digest','command_kind')}
        req['argv']=[permit['executable'],'gateway','start']
        req['gate']={'schema':2,'registry_id':reg['registry_id'],'epoch':2,'phase':'PERMIT_ISSUED',
                     'operation':'move-1','generation':permit['generation'],'permit_digest':permit['permit_digest']}
        self.assertTrue(evaluate_launch(reg,permit,req,trusted_checkpoint=cp,policy=policy,now=NOW)['structurally_admissible'])
        for key in permit:
            bad=copy.deepcopy(permit);bad[key]=digest('changed') if key!='schema' else 1
            if key!='permit_digest':seal(bad,'permit_digest')
            with self.subTest(key=key),self.assertRaises(SafeError):verify_permit(bad,registry=reg,trusted_checkpoint=cp,policy=policy,now=NOW)
        with self.assertRaises(SafeError):verify_permit(permit,registry=reg,trusted_checkpoint=oldcp,policy=policy,now=NOW)
        with self.assertRaises(SafeError):verify_permit(permit,registry=reg,trusted_checkpoint=cp,policy=policy,now=NOW+dt.timedelta(seconds=300))
        renewed=propose(reg,{'schema':2,'kind':'renew','issued_at':stamp(),'expires_at':stamp(NOW+dt.timedelta(seconds=500))})
        with self.assertRaises(SafeError):verify_permit(permit,registry=renewed['registry'],trusted_checkpoint=checkpoint(renewed['registry']),policy=policy,now=NOW)

    def test_later_operation_epoch_identity_uniqueness_and_old_history_time(self):
        self.api();reg=history('ACTIVE')[-1]['registry'];op=operation()
        op.update(id='move-2',source='host-b',target='host-a',parent_generation=digest('new'),
                  target_generation=digest('third'),source_identity_digest=digest('identity-b'),host_identity_digest=digest('identity-a'))
        action={'schema':2,'kind':'freeze','operation':op};later=NOW+dt.timedelta(days=1)
        p=propose(reg,action,later);self.assertEqual(p['event']['state']['epoch'],3)
        for key,value in [('id','move-1'),('source_identity_digest',digest('wrong')),('target_generation',op['parent_generation'])]:
            bad=copy.deepcopy(action);bad['operation'][key]=value
            with self.subTest(key=key),self.assertRaises(SafeError):propose(reg,bad,later)

    def test_required_policy_cannot_be_weakened_and_time_expiry_refuses(self):
        fn,_=self.api();reg=history('RELEASED')[-1]['registry']
        action={'schema':2,'kind':'issue','issued_at':stamp(),'expires_at':stamp(NOW+dt.timedelta(seconds=100))}
        args=inputs(reg,action)
        for mutation in (lambda x:x['policy']['evidence_requirements']['issue'].update(rules=[]),
                         lambda x:x['authorization'].update(expires_at=stamp()),
                         lambda x:x['authorization'].update(issued_at=stamp(NOW+dt.timedelta(seconds=1))),
                         lambda x:x['policy']['permit_policy'].update(max_lifetime_seconds=True),
                         lambda x:x['policy']['permit_policy'].update(allowed_command_kinds=['other'])):
            bad=copy.deepcopy(args);mutation(bad)
            seal(bad['policy']['evidence_requirements']['issue'],'requirements_digest');seal(bad['policy'],'policy_digest')
            bad['authorization']['policy_digest']=bad['policy']['policy_digest'];seal(bad['authorization'],'authorization_digest')
            with self.assertRaises(SafeError):fn(reg,action,**bad)
        for seconds in (0,-1,601):
            bad=dict(action,expires_at=stamp(NOW+dt.timedelta(seconds=seconds)))
            with self.subTest(seconds=seconds),self.assertRaises(SafeError):propose(reg,bad)
        reg=history('PERMIT_ISSUED')[-1]['registry']
        with self.assertRaises(SafeError):propose(reg,{'schema':2,'kind':'observe-activation'},NOW+dt.timedelta(seconds=300))

    def test_bounded_forward_replay_and_malformed_raw_events(self):
        self.api();from trasporto import authority_events as module
        reg=history('PERMIT_ISSUED')[-1]['registry']
        with patch.object(module,'HASH_BUDGET',1):
            with self.assertRaises(SafeError):module.registry_data(reg)
        for field,value in [('action',None),('policy',None),('evidence',None),('state',None),('sequence',True)]:
            bad=copy.deepcopy(reg);e=bad['events'][-1];e[field]=value
            e['event_hash']=digest({'registry_id':reg['registry_id'],**{k:v for k,v in e.items() if k!='event_hash'}});seal(bad,'registry_digest')
            with self.subTest(field=field),self.assertRaises(SafeError):module.registry_data(bad)
        from trasporto.authority import verify_successor
        from authority_fixtures import fixture
        legacy=fixture()[0]
        with self.assertRaises(SafeError):verify_successor(legacy,reg,trusted_previous_digest=legacy['registry_digest'])

    def test_prefix_budget_is_shared_across_predecessor_and_candidate(self):
        self.api();from trasporto import authority_events as module
        from trasporto.integrity import canonical
        steps=history('FREEZING');reg=steps[0]['registry'];candidate=steps[1]['registry']
        candidate_bytes=sum(len(canonical({'schema':2,'registry_id':candidate['registry_id'],'events':candidate['events'][:n]})) for n in (1,2))
        # Each document alone fits, but one proposal must not spend two budgets.
        with patch.object(module,'HASH_BUDGET',candidate_bytes):
            with self.assertRaises(SafeError):propose(reg,{'schema':2,'kind':'freeze','operation':operation()})

    def test_all_schema_two_pure_apis_with_full_discovery_traps(self):
        from authority_store_fixtures import no_discovery, binding, requirements, evidence
        from trasporto import authority as a, authority_events as e, evidence as v
        steps=history('ACTIVE');p=steps[3];reg=p['registry'];permit=p['permit'];cp=checkpoint(reg)
        renewal=propose(reg,{'schema':2,'kind':'renew','issued_at':stamp(),'expires_at':stamp(NOW+dt.timedelta(seconds=500))})
        revoked=propose(reg,{'schema':2,'kind':'revoke','permit_digest':permit['permit_digest'],'reason':'operator'})
        failed=propose(reg,{'schema':2,'kind':'fail','reason':'unknown'})
        req={k:permit[k] for k in ('registry_id','operation','generation','plan_digest','host','host_identity_digest','executable','executable_digest','command_kind')}
        req['argv']=[permit['executable'],'gateway','start']
        req['gate']={'schema':2,'registry_id':reg['registry_id'],'epoch':2,'phase':'PERMIT_ISSUED','operation':'move-1','generation':permit['generation'],'permit_digest':permit['permit_digest']}
        b=binding();r=requirements(['source-writers']);raw=[evidence('source-writers',b)]
        document=seal({'value':'generated'},'self_digest');policy=p['policy']['permit_policy']
        with no_discovery():
            v.integer(1);v.ids(['generated'],1);v.schema(2);v.timestamp(stamp());v.now_utc(NOW)
            v.check_binding(b);v.check_requirements(r);v.verify_evidence_set(raw,r,binding=b,now=NOW)
            for proposal in steps+[renewal,revoked,failed]:
                e.verify_proposal(proposal)
                e.propose_event(proposal['predecessor'],proposal['action'],evidence=proposal['evidence'],authorization=proposal['authorization'],policy=proposal['policy'],now=NOW)
                e.registry_data(proposal['registry'])
            e.permit_policy(policy);e.verify_permit_two(permit,registry=reg,trusted_checkpoint=cp,policy=policy,now=NOW)
            a.verify_document_digest(document,digest_field='self_digest',expected_digest=document['self_digest'])
            a.verify_registry(reg,trusted_checkpoint=cp)
            a.verify_successor(steps[2]['registry'],reg,trusted_previous_digest=steps[2]['registry']['registry_digest'])
            a.verify_permit(permit,registry=reg,trusted_checkpoint=cp,policy=policy,now=NOW)
            a.evaluate_launch(reg,permit,req,trusted_checkpoint=cp,policy=policy,now=NOW)

    def test_discovery_traps_really_reject_os_process_network_and_clocks(self):
        import os, socket, subprocess, time, sys
        from authority_store_fixtures import no_discovery
        previous=sys.getprofile()
        for operation in (lambda:open('generated'),lambda:os.open('generated',os.O_RDONLY),lambda:os.stat('generated'),
                          lambda:os.lstat('generated'),lambda:subprocess.run(['generated']),
                          lambda:socket.socket(),lambda:time.time(),lambda:dt.datetime.now(dt.timezone.utc),
                          lambda:dt.datetime.utcnow(),lambda:dt.date.today()):
            with self.subTest(operation=operation),self.assertRaises(AssertionError):
                with no_discovery():operation()
            self.assertIs(sys.getprofile(),previous)

    def test_new_pure_module_source_imports_and_clock_access_are_checked(self):
        import ast, inspect
        from trasporto import evidence, authority_events
        forbidden={'os','pathlib','socket','subprocess','time','urllib','requests','http','io'}
        for module in (evidence,authority_events):
            for node in ast.walk(ast.parse(inspect.getsource(module))):
                if isinstance(node,ast.Import):self.assertFalse({a.name.split('.')[0] for a in node.names}&forbidden)
                if isinstance(node,ast.ImportFrom):self.assertNotIn((node.module or '').split('.')[0],forbidden)
                if isinstance(node,ast.Attribute):self.assertNotIn(node.attr,('now','utcnow','today','stat','lstat','read_text','read_bytes','write_text','write_bytes'))
