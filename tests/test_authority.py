import copy
import datetime as dt
import importlib
import math
import unittest
from unittest.mock import patch
from authority_fixtures import fixture,rehash,checkpoint,NOW,POLICY
from trasporto.integrity import SafeError,digest

FLAGS=('executed','runtime_observed','distributed_fence','production_authorization')

class Authority(unittest.TestCase):
    def setUp(self):
        # Assert feature availability explicitly: missing module is an observed RED.
        self.assertIsNotNone(importlib.util.find_spec('trasporto.authority'),'pure authority verifier is missing')
        self.api=importlib.import_module('trasporto.authority')
        self.registry,self.permit_doc,self.request,self.anchor=fixture()
    def verify(self,registry=None,anchor=None):
        return self.api.verify_registry(self.registry if registry is None else registry,trusted_checkpoint=self.anchor if anchor is None else anchor)
    def permit(self,permit=None,registry=None,anchor=None,policy=None,now=NOW):
        return self.api.verify_permit(self.permit_doc if permit is None else permit,registry=self.registry if registry is None else registry,
            trusted_checkpoint=self.anchor if anchor is None else anchor,policy=POLICY if policy is None else policy,now=now)
    def launch(self,registry=None,permit=None,request=None,anchor=None,policy=None,now=NOW):
        return self.api.evaluate_launch(self.registry if registry is None else registry,self.permit_doc if permit is None else permit,
            self.request if request is None else request,trusted_checkpoint=self.anchor if anchor is None else anchor,policy=POLICY if policy is None else policy,now=now)
    def flags(self,result):
        for key in FLAGS:self.assertIs(result[key],False,key)
        self.assertLess(len(str(result)),4096)
    def refuse_registry(self,registry):
        rehash(registry)
        with self.assertRaises(SafeError):self.verify(registry,checkpoint(registry))
    def resign_permit(self,permit):
        permit['permit_digest']=digest({k:v for k,v in permit.items() if k!='permit_digest'})
        return permit
    def align_permit(self,permit):
        self.resign_permit(permit)
        registry=copy.deepcopy(self.registry);registry['events'][-1]['state']['active_permit_digest']=permit['permit_digest'];rehash(registry)
        return registry,checkpoint(registry)
    def test_complete_current_snapshot_and_limits(self):
        result=self.verify();self.assertIs(result['current_snapshot_trusted'],True);self.flags(result)
        self.assertEqual(result['declared_writer_count'],0)
    def test_all_normal_phases_are_valid_but_only_eligible_launch(self):
        for phase in ('GENESIS','FREEZING','RELEASED','PERMIT_ISSUED','VERIFYING','ACTIVE'):
            r,p,q,a=fixture(phase)
            with self.subTest(phase=phase):
                self.flags(self.verify(r,a))
                if phase in ('PERMIT_ISSUED','VERIFYING','ACTIVE'):
                    result=self.launch(r,p,q,a);self.assertTrue(result['structurally_admissible']);self.flags(result)
                else:
                    with self.assertRaises(SafeError):self.launch(r,p,q,a)
    def test_prefix_trust_is_lineage_not_current_authority(self):
        old=checkpoint(self.registry,1)
        self.assertIs(self.verify(anchor=old)['current_snapshot_trusted'],False)
        with self.assertRaises(SafeError):self.permit(anchor=old)
        with self.assertRaises(SafeError):self.launch(anchor=old)
    def test_checkpoint_every_field_binds(self):
        for key,value in {'registry_id':'other','epoch':1,'sequence':1,'head_hash':'a'*64,'snapshot_digest':'b'*64}.items():
            a=copy.deepcopy(self.anchor);a[key]=value
            with self.subTest(key=key),self.assertRaises(SafeError):self.verify(anchor=a)
    def test_checkpoint_unknown_fields_no_trusted_boolean_and_types(self):
        for key,value in [('trusted',True),('epoch',True),('sequence',True),('epoch',0),('sequence',0),('head_hash','A'*64),('snapshot_digest',None)]:
            a=copy.deepcopy(self.anchor);a[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(SafeError):self.verify(anchor=a)
    def test_self_consistent_rollback_cannot_match_newer_checkpoint(self):
        old=copy.deepcopy(self.registry);old['events']=old['events'][:1];rehash(old)
        with self.assertRaises(SafeError):self.verify(old)
    def test_fork_recomputed_prefix_cannot_match_trusted_checkpoint(self):
        r=copy.deepcopy(self.registry);r['events'][0]['state']['active_generation']=digest('fork');r['events'][1]['state']['operation']['parent_generation']=digest('fork')
        for event in r['events'][2:]:event['state']['operation']['parent_generation']=digest('fork')
        r['events'][1]['state']['active_generation']=digest('fork');rehash(r)
        with self.assertRaises(SafeError):self.verify(r)
    def test_successor_requires_trusted_previous_digest_and_exact_append(self):
        previous=copy.deepcopy(self.registry);previous['events']=previous['events'][:1];rehash(previous)
        result=self.api.verify_successor(previous,self.registry,trusted_previous_digest=previous['registry_digest'])
        self.assertIs(result['current_snapshot_trusted'],False);self.assertTrue(result['lineage_valid']);self.flags(result)
        for p,c,d in [(previous,self.registry,'a'*64),(self.registry,self.registry,self.registry['registry_digest']),
                       (self.registry,previous,self.registry['registry_digest'])]:
            with self.subTest(p=len(p['events']),c=len(c['events'])),self.assertRaises(SafeError):self.api.verify_successor(p,c,trusted_previous_digest=d)
    def test_successor_fork_rejected_without_checkpoint_promotion(self):
        previous=copy.deepcopy(self.registry);previous['events']=previous['events'][:1];rehash(previous)
        fork=copy.deepcopy(self.registry);fork['events'][0]['state']['hosts'][1]['role']='HIBERNATED_STANDBY';rehash(fork)
        with self.assertRaises(SafeError):self.api.verify_successor(previous,fork,trusted_previous_digest=previous['registry_digest'])
    def test_registry_hash_and_chain_links(self):
        for key,value in [('event_hash','a'*64),('previous_hash','b'*64),('sequence',2),('sequence',True)]:
            r=copy.deepcopy(self.registry);r['events'][0][key]=value;r['registry_digest']=digest({k:v for k,v in r.items() if k!='registry_digest'})
            with self.subTest(key=key),self.assertRaises(SafeError):self.verify(r,checkpoint(r))
        r=copy.deepcopy(self.registry);r['registry_digest']='0'*64
        with self.assertRaises(SafeError):self.verify(r)
    def test_strict_registry_event_state_operation_host_fields(self):
        locations=(lambda r:r,lambda r:r['events'][0],lambda r:r['events'][0]['state'],lambda r:r['events'][1]['state']['operation'],lambda r:r['events'][0]['state']['hosts'][0])
        for i,location in enumerate(locations):
            for extra in (True,False):
                r=copy.deepcopy(self.registry);obj=location(r)
                if extra:obj['unknown']=False
                else:obj.pop(next(iter(obj)))
                with self.subTest(i=i,extra=extra),self.assertRaises(SafeError):
                    # Some missing fields cannot be rehashed; hash only if possible.
                    if i==1 and not extra:r['registry_digest']=digest({k:v for k,v in r.items() if k!='registry_digest'})
                    elif i!=0 or extra:rehash(r)
                    self.verify(r,self.anchor)
    def test_schema_epoch_flags_and_digest_type_confusion(self):
        for key,value in [('epoch',True),('epoch',0),('epoch',1.0),('automatic_failover_allowed',True),('automatic_rollback_allowed',0),('active_generation','A'*64),('phase','UNKNOWN')]:
            r=copy.deepcopy(self.registry);r['events'][0]['state'][key]=value
            with self.subTest(key=key,value=value):self.refuse_registry(r)
        for value in (True,2,'1'):
            r=copy.deepcopy(self.registry);r['schema']=value
            with self.subTest(schema=value):self.refuse_registry(r)
    def test_roles_duplicates_and_declaration_coherence(self):
        changes=[lambda s:s['hosts'].append(copy.deepcopy(s['hosts'][0])),lambda s:s['hosts'][1].update(role='ACTIVE_WRITER'),
                 lambda s:s['hosts'][0].update(role='UNKNOWN'),lambda s:s.update(active_host='host-b'),
                 lambda s:s.update(active_generation=None),lambda s:s['hosts'][0].update(role='made-up'),lambda s:s.update(hosts=[])]
        for i,change in enumerate(changes):
            r=copy.deepcopy(self.registry);change(r['events'][0]['state'])
            with self.subTest(i=i):self.refuse_registry(r)
    def test_genesis_must_be_active_without_operation_or_permit(self):
        for change in (lambda s:s.update(phase='FREEZING'),lambda s:s.update(operation=copy.deepcopy(self.registry['events'][1]['state']['operation'])),lambda s:s.update(active_permit_digest='a'*64)):
            r=copy.deepcopy(self.registry);change(r['events'][0]['state']);self.refuse_registry(r)
    def test_routes_no_skip_same_phase_recovery_or_epoch_rewrite(self):
        for index,key,value in [(1,'phase','RELEASED'),(1,'phase','ACTIVE'),(1,'epoch',1),(1,'epoch',3),(2,'epoch',3),(3,'phase','FREEZING')]:
            r=copy.deepcopy(self.registry);r['events'][index]['state'][key]=value
            with self.subTest(index=index,key=key,value=value):self.refuse_registry(r)
    def test_operation_binding_immutability_all_fields(self):
        op=self.registry['events'][1]['state']['operation']
        for key in op:
            if key=='release_digest':continue
            r=copy.deepcopy(self.registry);later=r['events'][2]['state']['operation'];later[key]=self.different(later[key])
            with self.subTest(key=key):self.refuse_registry(r)
    @staticmethod
    def different(value):
        if type(value) is int:return value+1
        if isinstance(value,str) and len(value)==64:return 'f'*64 if value!='f'*64 else 'e'*64
        if isinstance(value,str) and value.startswith('/'):return '/opt/other/bin/openclaw'
        return 'different'
    def test_freeze_source_parent_target_epoch_and_missing_stages(self):
        for key,value in [('source','host-b'),('target','host-a'),('target','absent'),('parent_generation','a'*64),('environment_digest',None),('prestage_digest',None),('host_identity_digest',None),('target_generation',True)]:
            r=copy.deepcopy(self.registry);r['events'][1]['state']['operation'][key]=value
            with self.subTest(key=key,value=value):self.refuse_registry(r)
    def test_release_is_complete_immutable_and_zero_writer(self):
        for index,key,value in [(2,'release_digest',None),(3,'release_digest','a'*64)]:
            r=copy.deepcopy(self.registry);r['events'][index]['state']['operation'][key]=value
            with self.subTest(index=index):self.refuse_registry(r)
        for index in (2,3):
            r=copy.deepcopy(self.registry);s=r['events'][index]['state'];s['hosts'][1]['role']='ACTIVE_WRITER';s.update(active_host='host-b',active_generation=s['operation']['target_generation'])
            with self.subTest(index=index):self.refuse_registry(r)
    def test_permit_and_activation_cannot_be_invented_by_phase_only(self):
        for phase,index in [('PERMIT_ISSUED',3),('VERIFYING',4),('ACTIVE',5)]:
            r,p,q,a=fixture(phase);r['events'][index]['state']['active_permit_digest']=None
            with self.subTest(phase=phase):self.refuse_registry(r)
        r,p,q,a=fixture('VERIFYING');s=r['events'][-1]['state'];s.update(active_host=None,active_generation=None);s['hosts'][1]['role']='RECOVERY_TARGET';self.refuse_registry(r)
    def test_failure_preserves_all_facts_and_is_terminal_never_launches(self):
        for phase in ('GENESIS','FREEZING','RELEASED','PERMIT_ISSUED','VERIFYING','ACTIVE'):
            r,p,q,a=fixture(phase);event=copy.deepcopy(r['events'][-1]);event['state']['phase']='ROLLBACK_REQUIRED';r['events'].append(event);rehash(r);a=checkpoint(r)
            with self.subTest(phase=phase):
                self.verify(r,a)
                with self.assertRaises(SafeError):self.launch(r,p,q,a)
                bad=copy.deepcopy(r);bad['events'][-1]['state']['epoch']+=1;self.refuse_registry(bad)
                bad=copy.deepcopy(r);bad['events'].append(copy.deepcopy(bad['events'][-1]));self.refuse_registry(bad)
    def test_failure_cannot_fabricate_release_or_activation(self):
        for phase in ('FREEZING','RELEASED','PERMIT_ISSUED'):
            r,p,q,a=fixture(phase);s=copy.deepcopy(r['events'][-1]);s['state']['phase']='ROLLBACK_REQUIRED';s['state']['operation']['release_digest']='b'*64;r['events'].append(s)
            with self.subTest(phase=phase):self.refuse_registry(r)
    def test_permit_every_binding_with_valid_self_hash(self):
        # Rebind registry permit pointer too: digest mismatches must not mask field checks.
        for key in self.permit_doc:
            if key in ('permit_digest','issued_at','expires_at'):continue
            p=copy.deepcopy(self.permit_doc);p[key]=self.different(p[key]);r,a=self.align_permit(p)
            with self.subTest(key=key),self.assertRaises(SafeError):self.permit(p,r,a)
    def test_permit_self_hash_and_current_pointer(self):
        p=copy.deepcopy(self.permit_doc);p['permit_digest']='a'*64
        with self.assertRaises(SafeError):self.permit(p)
        r=copy.deepcopy(self.registry);r['events'][-1]['state']['active_permit_digest']='a'*64;rehash(r)
        with self.assertRaises(SafeError):self.permit(registry=r,anchor=checkpoint(r))
    def test_permit_unknown_missing_fields_and_legacy_times(self):
        for key in self.permit_doc:
            p=copy.deepcopy(self.permit_doc);p.pop(key)
            with self.subTest(key=key),self.assertRaises(SafeError):self.permit(p)
        p=copy.deepcopy(self.permit_doc);p['trusted']=True
        with self.assertRaises(SafeError):self.permit(p)
    def test_time_expiry_boundary_future_naive_invalid_and_lifetime(self):
        for issued,expires in [('2030-01-01T12:01:00+00:00','2030-01-01T12:05:00+00:00'),
                               ('2030-01-01T11:59:00+00:00','2030-01-01T12:00:00+00:00'),
                               ('2030-01-01T11:59:00','2030-01-01T12:05:00+00:00'),
                               ('2030-01-01T11:59:00+00:00','2030-01-01T12:05:00'),
                               ('not-a-time','2030-01-01T12:05:00+00:00'),
                               ('2030-01-01T11:59:00+00:00','2030-01-01T11:59:00+00:00'),
                               ('2030-01-01T11:59:00+00:00','2030-01-01T12:10:00+00:00')]:
            p=copy.deepcopy(self.permit_doc);p.update(issued_at=issued,expires_at=expires);r,a=self.align_permit(p)
            with self.subTest(issued=issued,expires=expires),self.assertRaises(SafeError):self.permit(p,r,a)
        for now in (None,'2030-01-01',NOW.replace(tzinfo=None),True):
            with self.subTest(now=now),self.assertRaises(SafeError):self.permit(now=now)
    def test_explicit_time_valid_at_issue_and_offsets(self):
        self.permit(now=dt.datetime(2030,1,1,11,59,tzinfo=dt.timezone.utc))
        self.permit(now=NOW.astimezone(dt.timezone(dt.timedelta(hours=5))))
    def test_policy_strict_bounds_allowlist_no_implicit_ttl(self):
        for key,value in [('schema',True),('max_lifetime_seconds',0),('max_lifetime_seconds',True),('max_lifetime_seconds',86401),('max_lifetime_seconds',math.inf),('max_lifetime_seconds','600'),('allowed_command_kinds',[]),('allowed_command_kinds',['gateway-start','gateway-start']),('allowed_command_kinds',['different']),('allowed_command_kinds',[True]),('unknown',True)]:
            policy=copy.deepcopy(POLICY);policy[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(SafeError):self.permit(policy=policy)
        for key in POLICY:
            policy=copy.deepcopy(POLICY);policy.pop(key)
            with self.subTest(missing=key),self.assertRaises(SafeError):self.permit(policy=policy)
    def test_request_every_binding(self):
        for key in self.request:
            if key in ('gate','argv'):continue
            request=copy.deepcopy(self.request);request[key]=self.different(request[key])
            with self.subTest(key=key),self.assertRaises(SafeError):self.launch(request=request)
    def test_gate_every_binding_and_strict_schema(self):
        for key in self.request['gate']:
            q=copy.deepcopy(self.request);q['gate'][key]=self.different(q['gate'][key])
            with self.subTest(key=key),self.assertRaises(SafeError):self.launch(request=q)
        for obj in ('request','gate'):
            q=copy.deepcopy(self.request);(q if obj=='request' else q['gate'])['trusted']=True
            with self.subTest(obj=obj),self.assertRaises(SafeError):self.launch(request=q)
    def test_command_argv_extra_changed_or_executable_and_nul(self):
        for argv in [[],['/opt/example/bin/openclaw','gateway','stop'],self.request['argv']+['--extra'],['/opt/other','gateway','start'],['/opt/example/bin/openclaw','bad\x00arg'],['/opt/example/bin/openclaw',True],'/opt/example/bin/openclaw']:
            q=copy.deepcopy(self.request);q['argv']=argv
            with self.subTest(argv=repr(argv)[:80]),self.assertRaises(SafeError):self.launch(request=q)
    def test_lexical_path_only_normalized_absolute_posix(self):
        for path in ['relative','//opt/tool','/opt//tool','/opt/../tool','/opt/./tool','/opt/tool/','/', '/opt/tool\x00','C:\\tool','/opt/\\tool']:
            r=copy.deepcopy(self.registry);r['events'][1]['state']['operation']['executable']=path
            with self.subTest(path=path):self.refuse_registry(r)
    def test_forged_summary_never_bypasses_raw_verification(self):
        summary={'current_snapshot_trusted':True,'structurally_admissible':True,'phase':'PERMIT_ISSUED','declared_writer_count':0}
        with self.assertRaises(SafeError):self.permit(registry=summary)
        with self.assertRaises(SafeError):self.launch(registry=summary)
        result=self.verify()
        with self.assertRaises(SafeError):self.launch(registry=result)
    def test_document_integrity_is_not_authority_and_strict_expected_digest(self):
        document={'schema':1,'value':'synthetic'};document['self_digest']=digest(document)
        result=self.api.verify_document_digest(document,digest_field='self_digest',expected_digest=document['self_digest']);self.flags(result)
        for expected in ('a'*64,True,None,'A'*64):
            with self.subTest(expected=expected),self.assertRaises(SafeError):self.api.verify_document_digest(document,digest_field='self_digest',expected_digest=expected)
        with self.assertRaises(SafeError):self.api.verify_document_digest(document,digest_field='missing',expected_digest=document['self_digest'])
    def test_bounded_noncanonical_recursive_and_oversized_inputs_safe(self):
        cycle={};cycle['cycle']=cycle
        nested={};current=nested
        for _ in range(100):current['nested']={};current=current['nested']
        for document in [cycle,nested,{'x':'x'*(8*1024*1024+1)},{'x':object()},{'x':float('nan')},{'x':(1,2)},{1:'not-string-key'},{'x':'\ud800'}]:
            with self.subTest(kind=type(document).__name__),self.assertRaises(SafeError):self.api.verify_document_digest(document,digest_field='self_digest',expected_digest='a'*64)
        for change in (lambda r:r.update(events=[]),lambda r:r.update(events=r['events']*257),lambda r:r['events'][0]['state'].update(hosts=[{'id':f'host-{i}','role':'UNKNOWN'} for i in range(257)])):
            r=copy.deepcopy(self.registry);change(r)
            with self.assertRaises(SafeError):self.verify(r)
        for argv in [['/opt/example/bin/openclaw']+['x']*256,['/opt/example/bin/openclaw','x'*65537]]:
            q=copy.deepcopy(self.request);q['argv']=argv
            with self.assertRaises(SafeError):self.launch(request=q)
    def test_inputs_not_mutated_and_errors_never_echo_payload(self):
        before=copy.deepcopy((self.registry,self.permit_doc,self.request,self.anchor,POLICY));self.launch();self.assertEqual(before,(self.registry,self.permit_doc,self.request,self.anchor,POLICY))
        q=copy.deepcopy(self.request);q['host']='PRIVATE-SENTINEL'
        with self.assertRaises(SafeError) as caught:self.launch(request=q)
        self.assertNotIn('PRIVATE-SENTINEL',str(caught.exception));self.assertLess(len(str(caught.exception)),200)
    def test_verifiers_no_files_network_process_or_clock_discovery(self):
        # Trap I/O in already-imported dependencies too, not just authority imports.
        with patch('builtins.open',side_effect=AssertionError('file I/O')),patch('os.open',side_effect=AssertionError('file I/O')),patch('os.stat',side_effect=AssertionError('probe')),patch('os.lstat',side_effect=AssertionError('probe')),patch('subprocess.run',side_effect=AssertionError('process')),patch('socket.socket',side_effect=AssertionError('network')),patch('time.time',side_effect=AssertionError('clock')):
            self.verify();self.permit();self.launch()
            r=copy.deepcopy(self.registry);r['events']=r['events'][:1];rehash(r)
            self.api.verify_successor(r,self.registry,trusted_previous_digest=r['registry_digest'])
        import ast,inspect
        source=inspect.getsource(self.api);tree=ast.parse(source)
        forbidden={'os','pathlib','socket','subprocess','time','urllib','requests','http'}
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):self.assertFalse({a.name.split('.')[0] for a in node.names}&forbidden)
            if isinstance(node,ast.ImportFrom):self.assertNotIn((node.module or '').split('.')[0],forbidden)
            if isinstance(node,ast.Attribute):self.assertNotIn(node.attr,('now','utcnow','today','stat','lstat','read_text','read_bytes','write_text','write_bytes'))

    def test_malformed_failure_operation_is_a_safe_refusal(self):
        for value in ([],True,'private-sentinel',17):
            r=copy.deepcopy(self.registry);r['events'][-1]['state'].update(phase='ROLLBACK_REQUIRED',operation=value);rehash(r)
            with self.subTest(kind=type(value).__name__),self.assertRaises(SafeError):self.verify(r,checkpoint(r))
    def test_oversized_numeric_policy_is_safe(self):
        p=copy.deepcopy(POLICY);p['max_lifetime_seconds']=2**2048
        with self.assertRaises(SafeError):self.permit(policy=p)
    def test_every_required_schema_field_missing_is_refused_safely(self):
        # Resign only the outer document so missing event/state fields reach the
        # real schema validators without the fixture helper recreating them.
        locations=(lambda r:r,lambda r:r['events'][0],lambda r:r['events'][0]['state'],lambda r:r['events'][1]['state']['operation'],lambda r:r['events'][0]['state']['hosts'][0])
        for index,location in enumerate(locations):
            for key in tuple(location(self.registry)):
                r=copy.deepcopy(self.registry);location(r).pop(key)
                if index>=2:rehash(r)
                elif not (index==0 and key=='registry_digest'):r['registry_digest']=digest({k:v for k,v in r.items() if k!='registry_digest'})
                with self.subTest(index=index,key=key),self.assertRaises(SafeError):self.verify(r)
        for key in self.anchor:
            a=copy.deepcopy(self.anchor);a.pop(key)
            with self.subTest(checkpoint=key),self.assertRaises(SafeError):self.verify(anchor=a)
        for key in self.request:
            q=copy.deepcopy(self.request);q.pop(key)
            with self.subTest(request=key),self.assertRaises(SafeError):self.launch(request=q)
        for key in self.request['gate']:
            q=copy.deepcopy(self.request);q['gate'].pop(key)
            with self.subTest(gate=key),self.assertRaises(SafeError):self.launch(request=q)
    def test_all_schema_field_type_confusions_are_safe(self):
        # Focus on raw malformed JSON types; a valid self-hash cannot grant a
        # type-confused epoch/schema or turn a container into an identifier.
        bad_values=(None,True,[],{},1.5)
        locations=(lambda r:r,lambda r:r['events'][0],lambda r:r['events'][0]['state'],lambda r:r['events'][1]['state']['operation'],lambda r:r['events'][0]['state']['hosts'][0])
        for index,location in enumerate(locations):
            for key,original in tuple(location(self.registry).items()):
                for bad in bad_values:
                    if type(bad) is type(original) or bad==original:continue
                    r=copy.deepcopy(self.registry);location(r)[key]=copy.deepcopy(bad)
                    # All values must be safely handled; no uncontrolled
                    # exception or changed input can escape the verifier.
                    if index>=2 or (index==1 and key=='state'):rehash(r)
                    elif not (index==0 and key=='registry_digest'):r['registry_digest']=digest({k:v for k,v in r.items() if k!='registry_digest'})
                    with self.subTest(index=index,key=key,kind=type(bad).__name__),self.assertRaises(SafeError):self.verify(r)
        for key in self.permit_doc:
            for bad in bad_values:
                if type(bad) is type(self.permit_doc[key]):continue
                p=copy.deepcopy(self.permit_doc);p[key]=copy.deepcopy(bad)
                with self.subTest(permit=key,kind=type(bad).__name__),self.assertRaises(SafeError):self.permit(p)
    def test_permit_pointer_cannot_renew_during_activation_or_final_active(self):
        for phase in ('VERIFYING','ACTIVE'):
            r,p,q,a=fixture(phase);r['events'][-1]['state']['active_permit_digest']='e'*64
            with self.subTest(phase=phase):self.refuse_registry(r)
    def test_missing_stage_references_refuse_even_with_resigned_permit(self):
        for key in ('release_digest','environment_digest','prestage_digest','host_identity_digest','executable_digest','plan_digest'):
            p=copy.deepcopy(self.permit_doc);p[key]=None;r,a=self.align_permit(p)
            with self.subTest(key=key),self.assertRaises(SafeError):self.permit(p,r,a)
    def test_multiple_operations_new_epoch_generation_and_revoked_old_permit(self):
        # A second complete synthetic handoff reverses source/target; no fixed
        # fleet, assumed first operation, or historical mutation may be required.
        r,old,q,a=fixture('ACTIVE');s=copy.deepcopy(r['events'][-1]['state'])
        op=copy.deepcopy(s['operation']);op.update(id='move-2',source='host-b',target='host-a',parent_generation=op['target_generation'],target_generation=digest('generation-c'),release_digest=None,host_identity_digest=digest('identity-a'))
        s.update(phase='FREEZING',epoch=3,operation=op,active_permit_digest=None)
        r['events'].append({'state':copy.deepcopy(s)})
        s['operation']['release_digest']=digest('release-2');s.update(phase='RELEASED',active_host=None,active_generation=None)
        s['hosts']=[{'id':'host-a','role':'RECOVERY_TARGET'},{'id':'host-b','role':'RELEASED'}];r['events'].append({'state':copy.deepcopy(s)})
        p=copy.deepcopy(old);p.update(operation='move-2',epoch=3,host='host-a',generation=op['target_generation'],release_digest=op['release_digest'],host_identity_digest=op['host_identity_digest']);self.resign_permit(p)
        s.update(phase='PERMIT_ISSUED',active_permit_digest=p['permit_digest']);r['events'].append({'state':copy.deepcopy(s)});rehash(r);a=checkpoint(r)
        self.flags(self.verify(r,a));self.flags(self.permit(p,r,a))
        with self.assertRaises(SafeError):self.permit(old,r,a)
        with self.assertRaises(SafeError):self.launch(r,old,q,a)
    def test_unrelated_generic_hosts_roles_are_supported(self):
        for role in ('PREPARED_OFFLINE','HIBERNATED_STANDBY','RETIRED','UNKNOWN','RECOVERY_TARGET','RELEASED'):
            r=copy.deepcopy(self.registry)
            for event in r['events']:event['state']['hosts'].append({'id':'other-host','role':role})
            rehash(r)
            with self.subTest(role=role):self.flags(self.verify(r,checkpoint(r)))
    def test_input_kind_errors_at_all_api_boundaries_are_safe(self):
        for value in (None,True,[],17,'private-sentinel'):
            with self.subTest(api='registry',kind=type(value).__name__),self.assertRaises(SafeError):self.api.verify_registry(value,trusted_checkpoint=self.anchor)
            with self.subTest(api='checkpoint',kind=type(value).__name__),self.assertRaises(SafeError):self.api.verify_registry(self.registry,trusted_checkpoint=value)
            with self.subTest(api='permit',kind=type(value).__name__),self.assertRaises(SafeError):self.api.verify_permit(value,registry=self.registry,trusted_checkpoint=self.anchor,policy=POLICY,now=NOW)
            with self.subTest(api='policy',kind=type(value).__name__),self.assertRaises(SafeError):self.api.verify_permit(self.permit_doc,registry=self.registry,trusted_checkpoint=self.anchor,policy=value,now=NOW)
            with self.subTest(api='request',kind=type(value).__name__),self.assertRaises(SafeError):self.api.evaluate_launch(self.registry,self.permit_doc,value,trusted_checkpoint=self.anchor,policy=POLICY,now=NOW)
    def test_finite_fractional_lifetime_policy_is_explicit(self):
        p=copy.deepcopy(POLICY);p['max_lifetime_seconds']=360.5;self.flags(self.permit(policy=p))
