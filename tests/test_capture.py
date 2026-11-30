from contextlib import closing
import copy
import hashlib
import tempfile
import unittest
from pathlib import Path
from trasporto.integrity import SafeError,canonical,digest,read_json
from capture_fixtures import inputs

class CaptureContracts(unittest.TestCase):
    def api(self):
        try:from trasporto import capture
        except ImportError:self.fail('missing S04 API')
        return capture
    def test_plan_raw_inputs_bound_and_canonical_not_file_hash(self):
        c=self.api()
        with tempfile.TemporaryDirectory() as d:
            p,i,cs,policy=inputs(Path(d).resolve());plan=c.plan_capture(p,i,capabilities=cs,policy=policy)
            self.assertEqual(plan['inputs']['inventory'],i)
            self.assertNotEqual(digest(plan),hashlib.sha256(canonical(plan)+b'\n').hexdigest())
            self.assertEqual(c.verify_capture_plan(plan,trusted_digest=digest(plan)),plan)
            changed=copy.deepcopy(plan);changed['inputs']['inventory']['entries'][0]['bytes']+=1
            with self.assertRaises(SafeError):c.verify_capture_plan(changed,trusted_digest=digest(changed))
    def test_unknown_binding_field_refused(self):
        c=self.api()
        with tempfile.TemporaryDirectory() as d:
            p,i,cs,policy=inputs(Path(d).resolve());i['binding']['unexpected']='x'
            with self.assertRaisesRegex(SafeError,'invalid-schema'):c.plan_capture(p,i,capabilities=cs,policy=policy)
    def test_bool_integer_and_unknown_budget_refused(self):
        c=self.api()
        with tempfile.TemporaryDirectory() as d:
            p,i,cs,policy=inputs(Path(d).resolve())
            for value in (True,0,1.1,float('inf')):
                bad=copy.deepcopy(policy);bad['budgets']['max_depth']=value
                with self.assertRaises(SafeError):c.plan_capture(p,i,capabilities=cs,policy=bad)
    def test_version_mismatch_both_directions_and_9_unadmitted(self):
        c=self.api()
        with tempfile.TemporaryDirectory() as d:
            p,i,cs,policy=inputs(Path(d).resolve())
            for a,b in [('2026.10.5','2026.10.9'),('2026.10.9','2026.10.5')]:
                bad=copy.deepcopy(p);bad['source']['openclaw_version']=a;bad['target']['openclaw_version']=b
                with self.assertRaises(SafeError):c.plan_capture(bad,i,capabilities=cs,policy=policy)
            p['source']['openclaw_version']=p['target']['openclaw_version']='2026.10.9'
            self.assertIn('profile-version-unaccepted',c.plan_capture(p,i,capabilities=cs,policy=policy)['blockers'])
    def test_native_verification_no_future_parent_or_selfhash(self):
        c=self.api()
        for name in ['generation_sha256','capture_set_sha256','sha256']:
            with self.assertRaises(SafeError):c.validate('Verify',{name:'a'*64})
    def test_duplicate_json_and_nonfinite_refused(self):
        self.api()
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'x'
            for data in ['{"a":1,"a":2}','{"a":NaN}']:
                path.write_text(data)
                with self.assertRaises(SafeError):read_json(path)

class CaptureInventory(unittest.TestCase):
    def test_bounded_deterministic_inventory_and_empty_modes(self):
        from trasporto.inventory import inventory
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root)
            folder=root/'source-state'/'empty';folder.mkdir();folder.chmod(0o750)
            from trasporto.inventory import physical_identity
            p['source']['roots'][0]['identity_receipt_digest']=physical_identity(root/'source-state')
            p['resources'].append({'id':'empty','key':{'root_id':'state','path':'empty'},'disposition':'non-db-base','required':True,'database_type':None,'agent_id':None,'provider_id':None})
            try:out=inventory(p,binding=i['binding'],policy=policy)
            except TypeError:self.fail('missing S04 API')
            self.assertEqual(out,inventory(p,binding=i['binding'],policy=policy))
            self.assertEqual([(e['key']['path'],e['mode']) for e in out['entries']],[('empty',0o750),('note.txt',0o600)])
    def test_hidden_sqlite_hardlink_symlink_and_bounds(self):
        from trasporto.inventory import inventory
        import sqlite3,os
        for fault in ['sqlite','hardlink','symlink','depth','entry','bytes']:
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();p,i,cs,policy=inputs(root);state=root/'source-state'
                if fault=='sqlite':
                    with closing(sqlite3.connect(state/'note.txt')) as db:pass
                    (state/'note.txt').unlink()
                    with closing(sqlite3.connect(state/'note.txt')) as db:db.execute('CREATE TABLE x(a)')
                if fault=='hardlink':os.link(state/'note.txt',state/'alias')
                if fault=='symlink':(state/'bad').symlink_to(state/'note.txt')
                if fault=='depth':
                    (state/'nested').mkdir();(state/'nested'/'deep').mkdir();policy['budgets']['max_depth']=1
                    p['resources'].append(dict(p['resources'][0],id='nested',key={'root_id':'state','path':'nested'}))
                if fault=='entry':policy['budgets']['max_entries']=1;(state/'extra').write_text('x')
                if fault=='bytes':policy['budgets']['max_source_bytes']=1
                try:
                    with self.assertRaises(SafeError):inventory(p,binding=i['binding'],policy=policy)
                except TypeError:self.fail('missing S04 API')

class OrderedCapture(unittest.TestCase):
    def test_blocked_and_missing_fresh_context_no_backend_or_output(self):
        from trasporto import capture as c
        if not hasattr(c,'capture_layers'):self.fail('missing S04 API')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root);cs[0]['status']='observed-only';plan=c.plan_capture(p,i,capabilities=cs,policy=policy)
            class Forbidden:
                def __getattribute__(self,name):raise AssertionError('backend called before admission')
            with self.assertRaises(SafeError):c.capture_layers(plan,trusted_plan_digest=digest(plan),backends={'official-openclaw-v1':Forbidden()})
            self.assertFalse((root/'capture-output').exists())
            cs[0]['status']='integration-passed';plan=c.plan_capture(p,i,capabilities=cs,policy=policy)
            with self.assertRaises(SafeError):c.capture_layers(plan,trusted_plan_digest=digest(plan),backends={})
            self.assertFalse((root/'capture-output').exists())
    def test_fresh_context_anchors_real_current_store_and_freeze(self):
        from trasporto import capture as c
        if not hasattr(c,'CaptureExecutionContext'):self.fail('missing S04 API')
        from authority_store_fixtures import history,checkpoint
        from trasporto.authority_store import AuthorityStore
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root);parent=root/'authority';parent.mkdir(mode=0o700);store=AuthorityStore(parent/'store',allowed_parent=parent,protected_roots=[root/'source-state']);steps=history('FREEZING');store.initialize(steps[0],operation_token='genesis');current=store.read_current()
            for n,proposal in enumerate(steps[1:]):store.commit(proposal,expected_head=current['head'],operation_token='step'+str(n));current=store.read_current()
            binding=i['binding'];binding['checkpoint_digest']=digest(current['checkpoint']);binding['epoch']=current['checkpoint']['epoch'];op=current['registry']['events'][-1]['state']['operation'];binding.update(operation_id=op['id'],approved_plan_digest=op['plan_digest'],source_identity_digest=op['source_identity_digest'],target_identity_digest=op['host_identity_digest'])
            observer=lambda expected,phase:{'binding':copy.deepcopy(expected),'observed':{'start':policy['now'],'end':policy['now']},'provenance_digest':expected['freeze']['provenance_digest']}
            ctx=c.CaptureExecutionContext(expected_binding=binding,trusted_checkpoint=current['checkpoint'],expected_head=current['head'],current_reader=store.read_current,freeze_observer=observer,clock=lambda:policy['now'],receipt_root=root,namespace_guard=lambda *args:None)
            self.assertEqual(ctx.check_current(binding,'initial',policy)['binding'],binding)
            bad=copy.deepcopy(binding);bad['checkpoint_digest']='f'*64
            with self.assertRaises(SafeError):ctx.check_current(bad,'initial',policy)
            ctx.freeze_observer=lambda expected,phase:dict(observer(expected,phase),provenance_digest='f'*64)
            with self.assertRaises(SafeError):ctx.check_current(binding,'final',policy)

class PreparedAssembly(unittest.TestCase):
    def test_full_prepared_dag_and_tampered_payload_never_commits(self):
        from trasporto import capture as c
        if not hasattr(c,'verify_capture_set'):self.fail('missing S04 API')
        from trasporto.capture_backends import OfficialCaptureBackend
        from trasporto.inventory import inventory
        from trasporto.transport import _metadata
        from capture_fixtures import execution,H
        from unittest.mock import patch
        import sys,os,json
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root);ctx,store=execution(root,i,policy);head=store.read_current()['head'];i=inventory(p,binding=i['binding'],policy=policy)
            launcher=root/'fake.py';launcher.write_text('unit only, never executed')
            backend=OfficialCaptureBackend(runtime=Path(sys.executable).resolve(),launcher=launcher,runtime_sha256=hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),launcher_sha256=hashlib.sha256(launcher.read_bytes()).hexdigest(),release='2026.10.5',profile_name='generated',source_state=root/'source-state',config_path=root/'source-state'/'openclaw.json')
            receipt=root/'synthetic-capability.json';receipt.write_text('synthetic unit capability, not official integration');cs[0].update(backend_code_sha256=backend.code_sha256,environment_digest=backend.environment_digest,platform_contract_digest=backend.platform_contract_digest,capability_receipt={'path':receipt.name,**_metadata(receipt,1000000)});policy['accepted_capability_digests']=[cs[0]['capability_receipt']['sha256']]
            def create(run):
                path=run.output_root/'archive.bin';path.write_bytes(b'fake archive unit double only');return {'artifact':run.file(path),'create_receipt':run.write('receipts/archive-create.json',{'verified':True}),'created':{'archiveRoot':'bundle','assets':[{'kind':'state','sourcePath':str(root/'source-state'),'archivePath':'bundle/payload'}]}}
            def verify(archive,run):return run.write('receipts/archive-verify.json',{'ok':True})
            def restore(archive,run):
                run.audit_root.mkdir(mode=0o700);payload=run.audit_root/'bundle'/'payload';payload.mkdir(parents=True);(payload/'note.txt').write_bytes((root/'source-state'/'note.txt').read_bytes());(payload/'note.txt').chmod(0o600)
                m={'schemaVersion':1,'runtimeVersion':'2026.10.5','archiveRoot':'bundle','assets':archive['created']['assets'],'sqliteSnapshots':[],'externalSymbolicLinks':[]};(run.audit_root/'bundle'/'manifest.json').write_text(json.dumps(m));return run.write('receipts/archive-restore.json',{'ok':True,'archiveRoot':'bundle'})
            plan=c.plan_capture(p,i,capabilities=cs,policy=policy)
            raw=(root/'packet.json').read_bytes();(root/'packet.json').write_bytes(b'changed same Packet ID')
            with self.assertRaises(SafeError):c.capture_layers(plan,trusted_plan_digest=digest(plan),backends={'official-openclaw-v1':backend,'execution_context':ctx})
            self.assertFalse(Path(policy['output_root']).exists());(root/'packet.json').write_bytes(raw)
            changed=copy.deepcopy(plan);changed['actions'].reverse()
            with self.assertRaises(SafeError):c.capture_layers(changed,trusted_plan_digest=digest(changed),backends={'official-openclaw-v1':backend,'execution_context':ctx})
            self.assertFalse(Path(policy['output_root']).exists())
            with patch.object(backend,'create_archive',side_effect=create),patch.object(backend,'verify_archive',side_effect=verify),patch.object(backend,'restore_archive_audit',side_effect=restore):result=c.capture_layers(plan,trusted_plan_digest=digest(plan),backends={'official-openclaw-v1':backend,'execution_context':ctx})
            self.assertFalse(result['committed']);self.assertEqual(store.read_current()['head'],head)
            runroot=Path(policy['output_root'])
            checked=c.verify_capture_set(result['manifest'],trusted_digest=result['manifest_sha256'],files=runroot,binding=plan['binding'],policy=policy)
            self.assertTrue(checked['source_coverage_complete']);self.assertFalse(checked['activation_allowed'])
            from authority_store_fixtures import history
            from trasporto.authority_store import HeadConflict
            proposal=history('RELEASED')[-1];store.commit(proposal,expected_head=head,operation_token='outer01')
            with self.assertRaises(HeadConflict):store.commit(proposal,expected_head=head,operation_token='stale01')
            with self.assertRaises(SafeError):ctx.check_current(plan['binding'],'stale-handoff',policy)
            self.assertTrue((runroot/'capture-set.json').exists());self.assertNotEqual(store.read_current()['head'],head)
            file=next((runroot/'semantic-payloads').iterdir());file.write_bytes(b'tamper')
            with self.assertRaises(SafeError):c.verify_capture_set(result['manifest'],trusted_digest=result['manifest_sha256'],files=runroot,binding=plan['binding'],policy=policy)

class InventoryContractHardening(unittest.TestCase):
    def test_variable_agent_namespaces_and_mount_refusal(self):
        from trasporto.inventory import inventory,physical_identity
        from unittest.mock import patch
        for agents in (1,2,4):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();p,i,cs,policy=inputs(root)
                for n in range(agents):
                    path=root/'source-state'/('agent-'+str(n));path.mkdir();(path/'note').write_text('agent namespace')
                    p['resources'].append({'id':'agent-'+str(n),'key':{'root_id':'state','path':path.name},'disposition':'non-db-base','required':True,'database_type':None,'agent_id':None,'provider_id':None})
                p['source']['roots'][0]['identity_receipt_digest']=physical_identity(root/'source-state')
                out=inventory(p,binding=i['binding'],policy=policy);self.assertEqual(len([e for e in out['entries'] if e['kind']=='file']),agents+1)
                original=Path.is_mount
                with patch.object(Path,'is_mount',lambda path:path.name=='agent-0' or original(path)):
                    with self.assertRaises(SafeError):inventory(p,binding=i['binding'],policy=policy)
    def test_added_leaf_during_scan_refuses(self):
        from trasporto.inventory import inventory
        from unittest.mock import patch
        import os
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root);state=root/'source-state';original=os.scandir;injected=[False]
            class Scan:
                def __init__(self,path):self.path=Path(path);self.scan=original(path)
                def __enter__(self):return self.scan
                def __exit__(self,*args):
                    self.scan.close()
                    if self.path==state and not injected[0]:(state/'late').write_text('late');injected[0]=True
            with patch('trasporto.inventory.os.scandir',Scan):
                with self.assertRaises(SafeError):inventory(p,binding=i['binding'],policy=policy)
    def test_plan_cannot_reclassify_profile_required_file(self):
        from trasporto.capture import plan_capture
        with tempfile.TemporaryDirectory() as d:
            p,i,cs,policy=inputs(Path(d).resolve());i['entries'][0]['disposition']='discard'
            with self.assertRaises(SafeError):plan_capture(p,i,capabilities=cs,policy=policy)
    def test_valid_native_verification_rejects_only_added_forward_field(self):
        from trasporto.capture import validate
        from capture_fixtures import H,NOW
        with tempfile.TemporaryDirectory() as d:
            p,i,cs,policy=inputs(Path(d).resolve());file={'path':'database.sqlite','bytes':1,'sha256':H}
            v={'schema':'trasporto-native-verification-v1','binding':i['binding'],'capture_plan_digest':H,'database_id':'global','database_type':'global','provider_id':'official-openclaw-v1','provider_capability_digest':H,'source_identity_receipt_digest':H,'artifact':file,'provider_manifest':dict(file,path='manifest.json'),'observed':{'start':NOW,'end':NOW},'readback':{'scope':'official-owner-schema-and-declared-probes','schema_digest':H,'tables':[],'checks':{k:True for k in ['integrity_ok','foreign_keys_empty','schema_ok','owner_binding_ok','content_readback_ok']}},'source_transaction_digest':None,'transformation':'official-portable-sanitized','status':'verified','activation_allowed':False,'writers_started':[]}
            validate('Verify',v)
            for field in ('generation_sha256','capture_set_sha256','self_sha256'):
                with self.assertRaises(SafeError):validate('Verify',dict(v,**{field:H}))

class NativeJoinHardening(unittest.TestCase):
    def test_native_cannot_relabel_role_capability_or_source(self):
        from trasporto import capture as c
        if not hasattr(c,'_verify_native_join'):self.fail('missing S04 API')
        from capture_fixtures import H,NOW
        with tempfile.TemporaryDirectory() as d:
            p,i,caps,policy=inputs(Path(d).resolve());binding=i['binding'];file={'path':'database.sqlite','bytes':1,'sha256':H};source=dict(i['entries'][0],database_id='global',disposition='native-db');database={'database_id':'global','key':source['key'],'database_type':'global','agent_id':None,'provider_id':'official-openclaw-v1','schema_contract_digest':H,'required':True}
            interval={'start':NOW,'end':NOW};readback={'scope':'official-owner-schema-and-declared-probes','schema_digest':H,'tables':[],'checks':{k:True for k in ['integrity_ok','foreign_keys_empty','schema_ok','owner_binding_ok','content_readback_ok']}}
            entry={'database_id':'global','database_type':'global','agent_id':None,'authority':'packet-native-sqlite-generation','source':source['key'],'restore':source['key'],'source_identity_receipt_digest':source['identity_digest'],'provider_id':'official-openclaw-v1','capability_digest':digest(caps[0]),'schema_contract_digest':H,'artifact':file,'provider_manifest':dict(file,path='manifest.json'),'verification':dict(file,path='verify.json'),'capture_interval':interval,'transformation':'official-portable-sanitized','state':'raw_audit_only'}
            receipt={'schema':'trasporto-native-verification-v1','binding':binding,'capture_plan_digest':H,'database_id':'global','database_type':'global','provider_id':'official-openclaw-v1','provider_capability_digest':digest(caps[0]),'source_identity_receipt_digest':source['identity_digest'],'artifact':file,'provider_manifest':entry['provider_manifest'],'observed':interval,'readback':readback,'source_transaction_digest':None,'transformation':'official-portable-sanitized','status':'verified','activation_allowed':False,'writers_started':[]}
            kwargs={'database':database,'source':source,'capability':caps[0],'capture_plan_digest':H,'binding':binding}
            c._verify_native_join(entry,receipt,**kwargs)
            for field,value,receiptfield in [('database_type','agent','database_type'),('capability_digest','f'*64,'provider_capability_digest'),('source_identity_receipt_digest','f'*64,'source_identity_receipt_digest')]:
                changed=copy.deepcopy(entry);changed[field]=value;vr=copy.deepcopy(receipt);vr[receiptfield]=value
                if field=='database_type':changed['agent_id']='demo'
                with self.subTest(field=field),self.assertRaises(SafeError):c._verify_native_join(changed,vr,**kwargs)

class DeclaredExternalInventory(unittest.TestCase):
    def test_known_external_link_is_typed_hashed_never_followed_and_not_ready(self):
        from trasporto.inventory import inventory,physical_identity
        from trasporto.capture import plan_capture,capture_layers
        from trasporto.coverage import reconcile_layers
        from capture_fixtures import layers_for
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root);link=root/'source-state'/'external';link.symlink_to(root/'missing-unavailable-external')
            p['resources'].append({'id':'external','key':{'root_id':'state','path':'external'},'disposition':'external','required':True,'database_type':None,'agent_id':None,'provider_id':None});p['source']['roots'][0]['identity_receipt_digest']=physical_identity(root/'source-state')
            out=inventory(p,binding=i['binding'],policy=policy);e=next(e for e in out['entries'] if e['kind']=='symlink')
            self.assertEqual(e['disposition'],'external');self.assertIsNotNone(e['link_payload_digest']);self.assertNotIn('missing-unavailable-external',jsontext:=canonical(out).decode())
            subset=copy.deepcopy(out);subset['entries']=[e for e in out['entries'] if e['kind']=='file'];layers=layers_for(subset);coverage=reconcile_layers(out,layers,policy=policy);self.assertTrue(coverage['source_coverage_complete']);self.assertFalse(coverage['restore_coverage_complete'])
            plan=plan_capture(p,out,capabilities=cs,policy=policy);self.assertIn('capability-unaccepted',plan['blockers'])
            with self.assertRaises(SafeError):capture_layers(plan,trusted_plan_digest=digest(plan),backends={})
            self.assertFalse(Path(policy['output_root']).exists())

class LegacyDispatch(unittest.TestCase):
    def test_legacy_command_and_plan_verifiers_refuse_capture_profile_safely(self):
        from trasporto.openclaw import command_plan
        from trasporto.plans import make_plan,verify_plan
        with tempfile.TemporaryDirectory() as d:
            p,i,caps,policy=inputs(Path(d).resolve())
            with self.assertRaises(SafeError):command_plan(p,'gateway-status',executable='/opt/example/openclaw',profile_name='generated')
            with self.assertRaises(SafeError):make_plan(p,'old-plan')
            body={'schema':1,'operation':'old-plan','profile':p,'inventory':[{'id':'note','root':'state','path':'note.txt','policy':'include','required':True,'entries':[{'path':'note.txt','kind':'file','size':1}],'reason':None}],'blockers':[]}
            forged=dict(body,generation=digest(body))
            with self.assertRaises(SafeError):verify_plan(forged,digest(forged))
