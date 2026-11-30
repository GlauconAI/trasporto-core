import copy,tempfile,unittest
from pathlib import Path
from trasporto.integrity import SafeError,digest
from trasporto.restore import compute_peak_space

COMPONENTS=('ciphertext','plaintext_chunks','assembled_payloads','restored_outputs','audit_restore','git_objects_and_indexes','provider_scratch','key_and_metadata','reserve')
def stage(free=120,**kw):return {'filesystem_identity_digest':'a'*64,'observed_owned_bytes':0,'observed_free_bytes':free,**dict.fromkeys(COMPONENTS,0),**kw}
class PeakPlanning(unittest.TestCase):
    def test_hand_calculated_peak_retained_floor(self):
        stages=[stage(ciphertext=10,provider_scratch=2,reserve=3),stage(ciphertext=10,plaintext_chunks=20,assembled_payloads=20,restored_outputs=40,provider_scratch=7,reserve=3)]
        peak=compute_peak_space(stages,deployment_lower_bound_bytes=120)
        self.assertEqual(peak['peak_bytes'],100);self.assertEqual(peak['required_free_bytes'],120)
        self.assertEqual(compute_peak_space(stages,deployment_lower_bound_bytes=80)['required_free_bytes'],100)
    def test_filesystems_not_summed_and_one_byte_short(self):
        a=stage(free=1000,ciphertext=100);b=stage(free=149,ciphertext=150,filesystem_identity_digest='b'*64)
        p=compute_peak_space([a,b],deployment_lower_bound_bytes=1)
        self.assertEqual(p['per_filesystem'][1]['required_additional_free_bytes'],150)
        self.assertEqual(p['per_filesystem'][1]['observed_free_bytes'],149)
    def test_unknown_bool_negative_overflow_refuse(self):
        for bad in ([],[stage(unknown=1)],[stage(ciphertext=True)],[stage(ciphertext=-1)],[stage(ciphertext=2**63-1,reserve=1)]):
            with self.subTest(bad=bad):
                with self.assertRaises(SafeError):compute_peak_space(bad,deployment_lower_bound_bytes=1)

class ProjectionContracts(unittest.TestCase):
    def test_projection_public_operation_exists(self):
        import trasporto.restore as module
        self.assertTrue(callable(getattr(module,'project_quarantine',None)),'missing narrow target-only projection')
    def test_restore_context_requires_constructor_floor_and_currentness(self):
        from trasporto.restore import RestoreExecutionContext
        with self.assertRaises(SafeError):RestoreExecutionContext(capture_context={'trusted':True},expected_floor_policy={'schema':'trasporto-deployment-floor-v1','deployment_lower_bound_bytes':1},free_space_reader=lambda:{},namespace_guard=lambda *x:None,capture_policy={})

class WholeRestore(unittest.TestCase):
    def setUp(self):
        from restore_unit_fixtures import fixture_at
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.f=fixture_at(Path(self.tmp.name));self.root=self.f['root']
    def restore(self,f=None):
        from trasporto.restore import restore_layers
        from restore_unit_fixtures import fake_unseal
        from unittest.mock import patch
        f=f or self.f
        with patch('trasporto.restore.unseal_file',side_effect=fake_unseal):return restore_layers(f['plan'],trusted_plan_digest=digest(f['plan']),backends=f['backends'])
    def test_valid_whole_set_and_semantic_readback(self):
        before=self.f['key'].read_bytes();head=self.f['store'].read_current()['head'];result=self.restore();self.assertFalse(result['committed']);self.assertEqual((self.root/'restored/state/note.txt').read_bytes(),b'generated fixture\n');self.assertEqual(self.f['key'].read_bytes(),before);self.assertEqual(self.f['store'].read_current()['head'],head);self.assertEqual(list(self.f['scratch'].iterdir()),[])
    def test_raw_plan_mutation_refuses_without_mkdir(self):
        self.f['plan']['inputs']['policy']['budgets']['max_rows']+=1
        with self.assertRaises(SafeError):self.restore()
        self.assertEqual(list(self.f['scratch'].iterdir()),[]);self.assertFalse((self.root/'restored').exists())
    def test_existing_empty_output_and_wrong_free_or_floor_refuse(self):
        from trasporto.restore import restore_layers
        from unittest.mock import patch
        rc=self.f['backends']['execution_context'];oldfree=rc.free;oldfloor=copy.deepcopy(rc.floor);oldreader=self.f['context'].current_reader
        for kind in ('existing','free','floor','current'):
            with self.subTest(kind=kind):
                rc=self.f['backends']['execution_context']
                if kind=='existing':(self.root/'restored').mkdir()
                if kind=='free':rc.free=lambda:{'unknown':0}
                if kind=='floor':rc.floor['deployment_lower_bound_bytes']+=1
                if kind=='current':self.f['context'].current_reader=lambda:{'head':None}
                with self.assertRaises(SafeError):restore_layers(self.f['plan'],trusted_plan_digest=digest(self.f['plan']),backends=self.f['backends'])
                self.assertEqual(list(self.f['scratch'].iterdir()),[])
                if kind=='existing':(self.root/'restored').rmdir()
                rc.free=oldfree;rc.floor=copy.deepcopy(oldfloor);self.f['context'].current_reader=oldreader
    def test_cipher_extra_missing_or_changed_refuse_before_runtime(self):
        from trasporto.restore import restore_layers
        root=Path(self.f['policy']['input_root']);extra=root/'foreign';extra.write_bytes(b'foreign')
        with self.assertRaises(SafeError):restore_layers(self.f['plan'],trusted_plan_digest=digest(self.f['plan']),backends=self.f['backends'])
        self.assertTrue(extra.exists());self.assertEqual(list(self.f['scratch'].iterdir()),[])
    def test_last_full_payload_mismatch_has_no_runtime_success(self):
        from unittest.mock import patch
        from restore_unit_fixtures import fake_unseal
        calls=[]
        def corrupt(source,destination,**kw):
            fake_unseal(source,destination,**kw);calls.append(destination)
            if len(calls)==2:Path(destination).write_bytes(b'wrong full bytes')
        from trasporto.restore import restore_layers
        from trasporto.transport import OwnedTree
        original_mkdir=OwnedTree.mkdir;directories=[]
        def mkdir(tree,name):directories.append(name);return original_mkdir(tree,name)
        with patch('trasporto.restore.unseal_file',side_effect=corrupt),patch.object(OwnedTree,'mkdir',mkdir),self.assertRaises(SafeError):restore_layers(self.f['plan'],trusted_plan_digest=digest(self.f['plan']),backends=self.f['backends'])
        self.assertNotIn('runtime',directories);self.assertFalse((self.root/'restored').exists());self.assertEqual(list(self.f['scratch'].iterdir()),[])
    def test_foreign_insertion_at_boundary_remains_and_blocks_cleanup(self):
        from unittest.mock import patch
        from restore_unit_fixtures import fake_unseal
        from trasporto.restore import restore_layers
        foreign=[]
        def guard(parent,identity,phase):
            if phase=='after-all-plaintext':
                tree=next(self.f['scratch'].iterdir());p=tree/'foreign';p.write_bytes(b'must remain');foreign.append(p)
        self.f['backends']['execution_context'].namespace=guard
        with patch('trasporto.restore.unseal_file',side_effect=fake_unseal),self.assertRaises(SafeError):restore_layers(self.f['plan'],trusted_plan_digest=digest(self.f['plan']),backends=self.f['backends'])
        self.assertTrue(foreign[0].exists());self.assertFalse((self.root/'restored').exists());self.assertTrue(self.f['key'].exists())

    def test_post_rename_fsync_failure_is_publication_unknown(self):
        import trasporto.restore as module
        from unittest.mock import patch
        from restore_unit_fixtures import fake_unseal
        original=module._directory_sync;parent=self.root;calls=[]
        def sync(path):
            if Path(path)==parent:
                calls.append(path)
                if len(calls)==2:raise OSError('injected post-rename sync failure')
            return original(path)
        with patch('trasporto.restore.unseal_file',side_effect=fake_unseal),patch('trasporto.restore._directory_sync',side_effect=sync),self.assertRaisesRegex(SafeError,'publication-unknown'):module.restore_layers(self.f['plan'],trusted_plan_digest=digest(self.f['plan']),backends=self.f['backends'])
        self.assertTrue((self.root/'restored/state/note.txt').exists());self.assertTrue(self.f['key'].exists())
    def test_strict_every_integer_and_extra_nested_policy(self):
        from trasporto.restore import plan_restore
        for field in self.f['policy']['budgets']:
            bad=copy.deepcopy(self.f['policy']);bad['budgets'][field]=True
            with self.subTest(field=field),self.assertRaises(SafeError):plan_restore(self.f['profile'],self.f['manifest'],inventory=self.f['inventory'],policy=bad)
        for key in ('root_map','space_stages','trusted_receipts'):
            bad=copy.deepcopy(self.f['policy']);bad[key][0]['unknown']=True
            with self.subTest(field=key),self.assertRaises(SafeError):plan_restore(self.f['profile'],self.f['manifest'],inventory=self.f['inventory'],policy=bad)
    def test_whole_receipt_vector_missing_duplicate_and_dag_mutation(self):
        from trasporto.restore import plan_restore
        for kind in ('missing','duplicate','different','generation','packet','layer'):
            bad=copy.deepcopy(self.f['policy']);mi=copy.deepcopy(self.f['manifest'])
            if kind=='missing':bad['trusted_receipts'].pop()
            elif kind=='duplicate':bad['trusted_receipts'].append(copy.deepcopy(bad['trusted_receipts'][0]))
            elif kind=='different':bad['trusted_receipts'][0]['digest']='f'*64
            elif kind=='generation':mi['native_generation']['document']['capture_plan_digest']='f'*64
            elif kind=='packet':mi['transfer']['binding']['packet']['sha256']='f'*64;bad['trusted_transfer_digest']=digest(mi['transfer'])
            else:mi['layers'][0]['document']['native_generation_sha256']='f'*64
            with self.subTest(kind=kind),self.assertRaises(SafeError):plan_restore(self.f['profile'],mi,inventory=self.f['inventory'],policy=bad)
        self.assertFalse((self.root/'restored').exists());self.assertEqual(list(self.f['scratch'].iterdir()),[])

    def test_payload_purpose_cannot_relabel_capture_document(self):
        from trasporto.restore import plan_restore
        mi=copy.deepcopy(self.f['manifest']);bad=copy.deepcopy(self.f['policy'])
        next(p for p in mi['transfer']['payloads'] if p['file']['path']=='capture-set.json')['purpose']='audit-only';bad['trusted_transfer_digest']=digest(mi['transfer'])
        with self.assertRaises(SafeError):plan_restore(self.f['profile'],mi,inventory=self.f['inventory'],policy=bad)

    def test_inventory_extension_refuses_old_reclassification_and_new_regular_data(self):
        from trasporto.layers import validate_inventory_extension
        from trasporto.inventory import inventory,physical_identity
        import os
        baseprofile=self.f['profile'];baseinv=self.f['inventory'];profile=copy.deepcopy(baseprofile);source=self.root/'extra-source';source.mkdir();(source/'new').write_text('not an external reference');profile['source']['roots'].append({'id':'extra','source_path':str(source),'identity_receipt_digest':physical_identity(source)});profile['resources'].append({'id':'new','key':{'root_id':'extra','path':'new'},'disposition':'non-db-base','required':True,'database_type':None,'agent_id':None,'provider_id':None});cp=copy.deepcopy(self.f['backends']['execution_context'].capture_policy);observed=inventory(profile,binding=baseinv['binding'],policy=cp)
        with self.assertRaises(SafeError):validate_inventory_extension(profile,observed,base_profile=baseprofile,base_inventory=baseinv)
        changed=copy.deepcopy(baseprofile);changed['resources'][0]['required']=False
        with self.assertRaises(SafeError):validate_inventory_extension(changed,baseinv,base_profile=baseprofile,base_inventory=baseinv)
    def test_additive_typed_link_source_seal_restore_no_flattening(self):
        import os,sys
        from trasporto.git_restore import GitBackend,capture_repositories,CONFIG_POLICY,tool_metadata
        from trasporto.inventory import inventory,physical_identity
        from trasporto.layers import seal_layers
        from trasporto.integrity import read_json
        from trasporto.restore import plan_restore,_link_vector
        from unittest.mock import patch
        profile=copy.deepcopy(self.f['profile']);cp=self.f['backends']['execution_context'].capture_policy;source=self.root/'extra-links';source.mkdir();refs=source/'refs';refs.mkdir(mode=0o750);outside=self.root/'outside';outside.write_bytes(b'outside stays private');(refs/'relative').symlink_to('.');(refs/'absolute').symlink_to(outside);profile['source']['roots'].append({'id':'links','source_path':str(source),'identity_receipt_digest':physical_identity(source)});profile['resources'].append({'id':'links','key':{'root_id':'links','path':'refs'},'disposition':'external','required':True,'database_type':None,'agent_id':None,'provider_id':None});inv=inventory(profile,binding=self.f['inventory']['binding'],policy=cp)
        tool=Path(sys.executable).resolve();git=GitBackend(tool,tool_sha256=tool_metadata(tool)['sha256'],environment={'HOME':str(self.root),'TMPDIR':str(self.root),'PATH':os.defpath},timeout=10,max_stdout_bytes=10**6,execution_context=self.f['context'],scratch_parent=self.root,budgets=cp['budgets']);capture={'root':cp['output_root'],'manifest':read_json(Path(cp['output_root'])/'capture-set.json'),'trusted_sha256':self.f['policy']['trusted_capture_set_sha256']};supplement=capture_repositories(profile,inv,capture=capture,policy={'schema':'trasporto-source-supplement-policy-v1','binding':inv['binding'],'capture_policy':cp,'output_root':str(self.root/'extra-supplement'),'git_configuration_policy_digest':CONFIG_POLICY,'repositories':[]},backend=git)
        from trasporto.transport import _metadata
        def fake_seal(source,destination,**kw):
            Path(destination).write_bytes(b'unit-cipher:'+Path(source).read_bytes());Path(destination).chmod(0o600);return {'schema':1,'algorithm':'age-1.3.2-X25519','operation':kw['operation'],'generation':kw['generation'],'plan_digest':kw['plan_digest'],'plaintext':_metadata(source,10**7),'ciphertext':_metadata(destination,10**7)}
        age=self.f['backends']['age-native-v1']
        with patch('trasporto.transport.seal_file',side_effect=fake_seal):sealed=seal_layers(capture,supplement,policy={'schema':'trasporto-seal-policy-v1','binding':inv['binding'],'capture_policy':cp,'output_root':str(self.root/'extra-encrypted'),'recipient':'unit-recipient','chunk_bytes':10000,'max_ciphertext_bytes':100000},backend=age)
        policy=copy.deepcopy(self.f['policy']);policy.update(input_root=str(self.root/'extra-encrypted'),output_root=str(self.root/'restored-extra'),trusted_transfer_digest=digest(sealed['manifest']),trusted_transfer_file_sha256=sealed['manifest_sha256'],trusted_receipts=sealed['trusted_receipts']);policy['root_map'].append({'root_id':'links','staging_relative':'links','formal_path_digest':digest('links')});policy['forbidden_roots'].append(str(source));policy['external_links']=[_link_vector(e,source) for d in sealed['restore_input']['layers'] if d['document']['kind']=='external-links' for e in d['document']['entries'] if e['kind']=='symlink'];f=dict(self.f,profile=profile,inventory=inv,manifest=sealed['restore_input'],policy=policy,plan=plan_restore(profile,sealed['restore_input'],inventory=inv,policy=policy));result=self.restore(f);self.assertEqual(len(result['receipt']['readback']['external_links']),2);self.assertTrue((self.root/'restored-extra/links/refs/relative').is_symlink());self.assertEqual(os.readlink(self.root/'restored-extra/links/refs/absolute'),str(outside));self.assertEqual(outside.read_bytes(),b'outside stays private')


    def test_packet_path_is_constructor_bound_before_any_packet_read(self):
        from unittest.mock import patch
        plan=copy.deepcopy(self.f['plan']);plan['binding']['packet']['canonical_path']=str(self.root/'foreign-packet')
        with patch('trasporto.layers.check_packet') as reader,self.assertRaises(SafeError):self.f['backends']['execution_context'].check(plan,'test',self.f['backends']['execution_context'].capture_policy)
        reader.assert_not_called()


    def test_currentness_refuses_before_bulk_file_io(self):
        from unittest.mock import patch
        from trasporto.restore import restore_layers
        self.f['context'].current_reader=lambda:{'head':None}
        with patch('trasporto.restore.verify_physical_transfer',side_effect=AssertionError('bulk input read before currentness')) as reader,self.assertRaises(SafeError):restore_layers(self.f['plan'],trusted_plan_digest=digest(self.f['plan']),backends=self.f['backends'])
        reader.assert_not_called();self.assertEqual(list(self.f['scratch'].iterdir()),[])

class QuarantineProjection(unittest.TestCase):
    def setUp(self):
        from restore_unit_fixtures import projection_fixture
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve();self.raw,self.decisions,self.cache,self.backend,self.context,self.cp=projection_fixture(self.root);self.before=self.raw.read_bytes();self.target=self.root/'projection.sqlite'
    def test_raw_typed_rows_preserved_cache_only_projection_and_move_invalidates(self):
        from trasporto.restore import project_quarantine,verify_projection_readback
        from trasporto.inventory import physical_identity
        from contextlib import closing
        import sqlite3,os
        receipt=project_quarantine(self.raw,self.target,context=self.context,backend=self.backend);self.assertEqual(self.raw.read_bytes(),self.before);self.assertFalse(receipt['operational_ready']);self.assertEqual(receipt['cache_rows_after'],0);self.assertEqual(receipt['unresolved_decision_count'],len(self.decisions))
        with closing(sqlite3.connect(self.target)) as db:self.assertEqual(db.execute('SELECT * FROM quarantined_databases ORDER BY path').fetchall(),sorted(self.decisions));self.assertEqual(db.execute('SELECT * FROM agent_integrity_verifications').fetchall(),[])
        actual=dict(self.context,physical_database_identity_digest=physical_identity(self.target));moved=self.root/'moved.sqlite';os.rename(self.target,moved)
        with self.assertRaises(SafeError):verify_projection_readback(self.raw,moved,context=actual,backend=self.backend)
        self.assertEqual(self.raw.read_bytes(),self.before)
    def test_every_projection_anchor_mutation_refuses_before_worker(self):
        from trasporto.restore import project_quarantine
        from unittest.mock import patch
        for field in ('raw_generation_sha256','schema_contract_digest','provider_policy_digest','transform_code_sha256','transform_policy_digest','target_identity_digest','formal_roots_digest','physical_database_identity_digest'):
            context=copy.deepcopy(self.context);context[field]='f'*64
            with self.subTest(field=field),patch('trasporto.quarantine.project_cache') as worker,self.assertRaises(SafeError):project_quarantine(self.raw,self.target,context=context,backend=self.backend)
            worker.assert_not_called();self.assertFalse(self.target.exists());self.assertEqual(self.raw.read_bytes(),self.before)
        context=copy.deepcopy(self.context);context['binding']['packet']['sha256']='f'*64
        with patch('trasporto.quarantine.project_cache') as worker,self.assertRaises(SafeError):project_quarantine(self.raw,self.target,context=context,backend=self.backend)
        worker.assert_not_called()
    def test_projection_current_guard_failure_has_no_success_and_raw_unchanged(self):
        from trasporto.restore import project_quarantine
        def fail(parent,identity,phase):
            if phase=='before-projection-publication':raise SafeError('injected-current-refusal')
        self.backend.guard=fail
        with self.assertRaises(SafeError):project_quarantine(self.raw,self.target,context=self.context,backend=self.backend)
        self.assertFalse(self.target.exists());self.assertFalse((self.root/'projection.sqlite.verification.json').exists());self.assertEqual(self.raw.read_bytes(),self.before)
    def test_json_projection_context_cannot_select_trust(self):
        from trasporto.restore import project_quarantine
        self.backend.projection_context={'trusted':True}
        with self.assertRaises(SafeError):project_quarantine(self.raw,self.target,context=self.context,backend=self.backend)
        self.assertFalse(self.target.exists());self.assertEqual(self.raw.read_bytes(),self.before)
    def test_transaction_fault_rolls_back_in_isolated_worker(self):
        import json,os,subprocess,sys
        from contextlib import closing
        import sqlite3
        import trasporto.quarantine as q
        target=self.root/'fault.sqlite';result=self.root/'fault-result.json';program='''import sys,json,sqlite3
sys.path.insert(0,sys.argv[1])
from trasporto.quarantine import _projection_worker
real=sqlite3.connect
count=0
class Proxy:
 def __init__(self,c):self.c=c
 def __getattr__(self,n):return getattr(self.c,n)
 def execute(self,sql,*a):
  if sql=='DELETE FROM agent_integrity_verifications':raise sqlite3.OperationalError('injected transaction fault')
  return self.c.execute(sql,*a)
def connect(*a,**kw):
 global count
 c=real(*a,**kw)
 if '?mode=rw&' in str(a[0]):
  count+=1
  if count==2:return Proxy(c)
 return c
sqlite3.connect=connect
_projection_worker(sys.argv[2],sys.argv[3],json.loads(sys.argv[4]),sys.argv[5])
'''
        run=subprocess.run([str(Path(sys.executable).resolve()),'-I','-B','-c',program,str(Path(q.__file__).resolve().parent.parent),str(self.raw),str(target),json.dumps(self.cp['budgets']),str(result)],env={'HOME':str(self.root),'TMPDIR':str(self.root),'PATH':os.defpath},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10);self.assertEqual(run.returncode,0);self.assertIs(json.loads(result.read_text())['ok'],False);self.assertEqual(self.raw.read_bytes(),self.before)
        with closing(sqlite3.connect(target)) as db:self.assertEqual(db.execute('SELECT * FROM agent_integrity_verifications ORDER BY path').fetchall(),sorted(self.cache))

class PinnedModes(unittest.TestCase):
    def test_nonempty_directory_zero_mode_finalized_through_pinned_fd(self):
        import os,time
        from trasporto.restore import apply_directory_modes
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();target=root/'target';target.mkdir();file=target/'content';file.write_bytes(b'content retained');fd=os.open(target,os.O_RDONLY|os.O_DIRECTORY);content=os.open(file,os.O_RDONLY);initial=os.fstat(fd)
            try:
                self.assertTrue(apply_directory_modes([({'mode':0},fd,initial)],deadline=time.monotonic()+2));self.assertEqual(os.fstat(fd).st_mode&0o777,0);self.assertEqual(os.read(content,100),b'content retained')
            finally:os.fchmod(fd,0o700);os.close(fd);os.close(content)
