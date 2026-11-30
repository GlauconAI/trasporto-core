"""Opt-in separate genuine profile2 capture/seal/restore chain, exact release5/9."""
import copy,hashlib,json,os,tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone
from trasporto.integrity import SafeError,canonical,digest,exclusive_json
from trasporto.transport import _metadata,_run

REQUIRED=('TRASPORTO_TEST_OPENCLAW','TRASPORTO_TEST_NODE','TRASPORTO_TEST_CAPTURE_ROOT','TRASPORTO_TEST_RESTORE_ROOT','TRASPORTO_TEST_GIT','TRASPORTO_TEST_AGE','TRASPORTO_TEST_AGE_KEYGEN','TRASPORTO_TEST_RESTORE_RELEASE')
@unittest.skipUnless(all(os.environ.get(k) for k in REQUIRED),'requires explicit pinned native tools and generated capture/restore parents/release')
class RealRestore(unittest.TestCase):
    def test_public_generated_full_chain(self):
        from restore_fixtures import genuine_capture
        from trasporto.git_restore import GitBackend,capture_repositories,CONFIG_POLICY,tool_metadata
        from trasporto.layers import AgeBackend,seal_layers
        from trasporto.restore import RestoreExecutionContext,plan_restore,restore_layers,COMPONENTS
        parent=Path(os.environ['TRASPORTO_TEST_RESTORE_ROOT']).resolve();root=Path(tempfile.mkdtemp(prefix='trasporto-restore-real-',dir=parent)).resolve();root.chmod(0o700);release=os.environ['TRASPORTO_TEST_RESTORE_RELEASE'];self.assertIn(release,('2026.10.5','2026.10.9'))
        print('RESTORE_PHASE genuine-capture',flush=True);f=genuine_capture(self,root,release);p=copy.deepcopy(f['profile']);inv=f['inventory'];cp=f['capture_policy'];binding=cp['binding'];ctx=f['context'];b=cp['budgets'];origin=f['store'].read_current()['head']
        env={'HOME':str(root/'git-home'),'TMPDIR':str(root/'git-tmp'),'PATH':os.defpath,'LANG':'C.UTF-8','TZ':'UTC'}
        gitpath=Path(os.environ['TRASPORTO_TEST_GIT']).resolve();git=GitBackend(gitpath,tool_sha256=tool_metadata(gitpath)['sha256'],environment=env,timeout=60,max_stdout_bytes=b['max_command_bytes'],execution_context=ctx,scratch_parent=root,budgets=b)
        capture={'root':cp['output_root'],'manifest':f['capture_result']['manifest'],'trusted_sha256':f['capture_result']['manifest_sha256']}
        # S05 extends, never edits, the immutable S04 inventory with disjoint
        # typed-reference roots. The inherited S04 symlink refusal stays intact.
        from trasporto.inventory import inventory as observe,physical_identity
        links=root/'source-links';links.mkdir(mode=0o700);refs=links/'refs';refs.mkdir(mode=0o750);outside=root/'external-sentinel';outside.write_bytes(b'external content never bulk copied');(refs/'relative').symlink_to('.');(refs/'absolute').symlink_to(outside)
        p['source']['roots'].append({'id':'links','source_path':str(links),'identity_receipt_digest':physical_identity(links)})
        p['resources'].append({'id':'typed-references','key':{'root_id':'links','path':'refs'},'disposition':'external','required':True,'database_type':None,'agent_id':None,'provider_id':None})
        known={(r['key']['root_id'],r['key']['path']) for r in p['resources']}
        for db in f['inventory']['databases']:
            if db['provider_id']!='official-openclaw-v1':continue
            source=next(Path(r['source_path']) for r in p['source']['roots'] if r['id']==db['key']['root_id'])/db['key']['path']
            for suffix in ('-wal','-shm','-journal'):
                key={'root_id':db['key']['root_id'],'path':db['key']['path']+suffix}
                if Path(str(source)+suffix).exists() and (key['root_id'],key['path']) not in known:p['resources'].append({'id':db['database_id']+'-audit'+suffix,'key':key,'disposition':'discard','required':False,'database_type':None,'agent_id':None,'provider_id':None})
        inv=observe(p,binding=binding,policy=cp)

        sp={'schema':'trasporto-source-supplement-policy-v1','binding':binding,'capture_policy':cp,'output_root':str(root/'supplement-output'),'git_configuration_policy_digest':CONFIG_POLICY,'delta_keys':[{'root_id':'state','path':'note.txt'}],'repositories':[{'repository_id':'repo','worktrees':[{'worktree_id':'main','location':{'root_id':'workspace','path':'repo'}},{'worktree_id':'linked','location':{'root_id':'workspace','path':'linked'}}]}]}
        print('RESTORE_PHASE public-source-git',flush=True);supplement=capture_repositories(p,inv,capture=capture,policy=sp,backend=git)
        agepath=Path(os.environ['TRASPORTO_TEST_AGE']).resolve();keygen=Path(os.environ['TRASPORTO_TEST_AGE_KEYGEN']).resolve();key=root/'identity';_run([keygen,'-o',key],root/'keygen-out',timeout=10,max_bytes=10000,env=env,cwd=root);key.chmod(0o600);_run([keygen,'-y',key],root/'recipient',timeout=10,max_bytes=256,env=env,cwd=root);recipient=(root/'recipient').read_text().strip();keyhash=_metadata(key,4096)
        age=AgeBackend(agepath,tool_sha256=_metadata(agepath,128*1024*1024)['sha256'],environment=env,execution_context=ctx,identity=key,recipient_digest=digest(recipient))
        print('RESTORE_PHASE public-source-seal',flush=True);sealed=seal_layers(capture,supplement,policy={'schema':'trasporto-seal-policy-v1','binding':binding,'capture_policy':cp,'output_root':str(root/'encrypted'),'recipient':recipient,'chunk_bytes':131072,'max_ciphertext_bytes':2*1024*1024},backend=age)
        scratch=root/'restore-scratch';scratch.mkdir(mode=0o700);floor={'schema':'trasporto-deployment-floor-v1','deployment_lower_bound_bytes':1024*1024};fs=digest({'device':root.stat().st_dev});free=__import__('shutil').disk_usage(root).free
        rb={'total_seconds':600,'command_seconds':60,'max_command_stdout':b['max_command_bytes'],'max_command_stderr':0,'max_entries':b['max_entries'],'max_depth':b['max_depth'],'max_payload_bytes':b['max_artifact_bytes'],'max_plaintext_bytes':b['max_source_bytes'],'max_output_bytes':b['max_artifact_bytes'],'max_memory_bytes':b['max_memory_bytes'],'max_scratch_bytes':b['max_scratch_bytes'],'max_rows':b['max_rows'],'max_row_bytes':b['max_row_bytes'],'max_database_pages':b['max_database_pages'],'busy_timeout_ms':b['busy_timeout_ms'],'pages_per_step':b['pages_per_step'],'max_steps':b['max_steps'],'max_page_work':b['max_page_work'],'max_age_seconds':1800,'max_clock_skew_seconds':30,'concurrency':1}
        policy={'schema':'trasporto-restore-policy-v1','binding':binding,'now':ctx.clock(),'expires_at':cp['expires_at'],'trusted_transfer_digest':digest(sealed['manifest']),'trusted_transfer_file_sha256':sealed['manifest_sha256'],'trusted_capture_set_sha256':capture['trusted_sha256'],'recipient_digest':digest(recipient),'trusted_receipts':sealed['trusted_receipts'],'accepted_capability_digests':cp['accepted_capability_digests'],'accepted_compatibility_digests':cp['accepted_compatibility_digests'],'approved_amendment_digest':cp['approved_amendment_digest'],'allowed_releases':[release],'input_root':str(root/'encrypted'),'output_root':str(root/'restored'),'scratch_parent':str(scratch),'forbidden_roots':cp['forbidden_roots']+[str(links)],'root_map':[{'root_id':r['id'],'staging_relative':r['id'],'formal_path_digest':digest(r['id'])} for r in inv['roots']],'external_links':[__import__('trasporto.restore',fromlist=['_link_vector'])._link_vector(e,links) for layer in sealed['restore_input']['layers'] if layer['document']['kind']=='external-links' for e in layer['document']['entries'] if e['kind']=='symlink'],'budgets':rb,'space_stages':[{'filesystem_identity_digest':fs,**{k:2*1024**3 for k in COMPONENTS},'observed_owned_bytes':0,'observed_free_bytes':free}],'deployment_lower_bound_bytes':floor['deployment_lower_bound_bytes'],'deployment_floor_policy_digest':digest(floor),'git_configuration_policy_digest':CONFIG_POLICY,'projection':'clear-cache-v1','execution_scope':'offline-generated-only'}
        print('RESTORE_PHASE pure-plan',flush=True);plan=plan_restore(p,sealed['restore_input'],inventory=inv,policy=policy);self.assertEqual(plan['blockers'],[])
        rc=RestoreExecutionContext(capture_context=ctx,expected_floor_policy=floor,free_space_reader=lambda:{fs:__import__('shutil').disk_usage(root).free},namespace_guard=ctx.namespace_guard,capture_policy=cp)
        # Complete pure-plan refusal cases: no backend invocation or output.
        for kind in ('transfer-digest','receipt-vector','raw-input-extra'):
            bad=copy.deepcopy(policy);mi=copy.deepcopy(sealed['restore_input'])
            if kind=='transfer-digest':bad['trusted_transfer_digest']='f'*64
            elif kind=='receipt-vector':bad['trusted_receipts'][0]['digest']='f'*64
            else:mi['native_generation']['document']['untrusted']=True
            with self.assertRaises(SafeError):plan_restore(p,mi,inventory=inv,policy=bad)
            self.assertFalse((root/'restored').exists())
        short=copy.deepcopy(policy);short['space_stages'][0]['observed_free_bytes']=1;blocked=plan_restore(p,sealed['restore_input'],inventory=inv,policy=short);self.assertIn('space-insufficient',blocked['blockers'])
        with self.assertRaises(SafeError):restore_layers(blocked,trusted_plan_digest=digest(blocked),backends={})
        self.assertEqual(list(scratch.iterdir()),[])
        wrongkey=root/'wrong-identity';_run([keygen,'-o',wrongkey],root/'wrong-keygen-out',timeout=10,max_bytes=10000,env=env,cwd=root);wrongkey.chmod(0o600)
        wrongage=AgeBackend(agepath,tool_sha256=_metadata(agepath,128*1024*1024)['sha256'],environment=env,execution_context=ctx,identity=wrongkey,recipient_digest=digest(recipient))
        execution_backends={**{k:v for k,v in f['backends'].items() if k!='execution_context'},'execution_context':rc,'git-local-v1':git,'age-native-v1':age}
        with self.assertRaises(SafeError):restore_layers(plan,trusted_plan_digest=digest(plan),backends=dict(execution_backends,**{'age-native-v1':wrongage}))
        self.assertEqual(list(scratch.iterdir()),[]);self.assertFalse((root/'restored').exists());self.assertEqual(_metadata(key,4096),keyhash);self.assertTrue(wrongkey.exists())
        print('RESTORE_PHASE fresh-restore',flush=True);result=restore_layers(plan,trusted_plan_digest=digest(plan),backends={**{k:v for k,v in f['backends'].items() if k!='execution_context'},'execution_context':rc,'git-local-v1':git,'age-native-v1':age})
        self.assertFalse(result['committed']);self.assertFalse(result['receipt']['operational_ready']);self.assertFalse(result['receipt']['formal_runtime_materialized']);self.assertEqual(f['store'].read_current()['head'],origin);self.assertEqual(_metadata(key,4096),keyhash)
        for spec in supplement['document']['git_specs']:
            for wt in spec['worktrees']:
                for e in wt['final_entries']:
                    target=root/'restored'/e['key']['root_id']/e['key']['path'];self.assertEqual(target.stat().st_mode&0o777,e['mode'])
                    if e['kind']=='file':self.assertEqual(_metadata(target,b['max_artifact_bytes']),{'bytes':e['bytes'],'sha256':e['sha256']})
        self.assertEqual(outside.read_bytes(),b'external content never bulk copied');self.assertEqual(len(result['receipt']['readback']['external_links']),2);self.assertTrue((root/'restored/links/refs/relative').is_symlink());self.assertEqual(os.readlink(root/'restored/links/refs/absolute'),str(outside));self.assertEqual(len(result['native_readbacks']),3);
        for r in supplement['document']['root_metadata']:self.assertEqual((root/'restored'/r['root_id']).stat().st_mode&0o777,r['mode'])
        self.assertEqual(len(result['receipt']['projection_receipts']),1)
        from trasporto.git_restore import verify_git_publication
        self.assertTrue(verify_git_publication(supplement['document']['git_specs'],destination=root/'restored',backend=git))
        exclusive_json(root/'restore-integration-receipt.json',{'release':release,'result':result,'tools':{str(tool):(tool_metadata(tool) if tool==gitpath else _metadata(tool,512*1024*1024)) for tool in (gitpath,agepath,keygen)},'full_public_source_chain':True,'activation_allowed':False,'writers_started':[]});print('GENERATED_RESTORE_RECEIPT '+str(root/'restore-integration-receipt.json'),flush=True)

    def test_target_only_quarantine_projection_all_typed_rows(self):
        from capture_fixtures import quarantine_fixture,inputs,execution
        from trasporto.quarantine import QuarantineCaptureBackend
        from trasporto.restore import project_quarantine,ProjectionExecutionContext
        from trasporto.inventory import physical_identity
        from contextlib import closing
        import sqlite3
        parent=Path(os.environ['TRASPORTO_TEST_RESTORE_ROOT']).resolve();root=Path(tempfile.mkdtemp(prefix='trasporto-projection-real-',dir=parent)).resolve();raw,decisions,cache,_=quarantine_fixture(root/'raw');p,inv,caps,policy=inputs(root);ctx,store=execution(root,inv,policy)
        backend=QuarantineCaptureBackend(trusted_source_root=raw.parent,expected_root_identity=physical_identity(raw.parent),expected_source_identity=physical_identity(raw),release=os.environ['TRASPORTO_TEST_RESTORE_RELEASE'],namespace_guard=ctx.namespace_guard);backend.projection_budgets=policy['budgets'];before=_metadata(raw,10**7);target=root/'projection.sqlite'
        import trasporto.quarantine as q
        descriptor={'path':raw.name,**before};context={'schema':'trasporto-projection-context-v1','binding':inv['binding'],'raw_generation_sha256':'a'*64,'raw_artifact':descriptor,'raw_restore':descriptor,'provider_id':backend.provider_id,'schema_contract_digest':q.SCHEMA_CONTRACT,'provider_policy_digest':digest(policy),'transform_id':'trasporto-quarantine-runtime-projection-v1','transform_code_sha256':_metadata(Path(q.__file__).resolve(),8*1024*1024)['sha256'],'transform_policy_digest':digest({'schema':'trasporto-quarantine-clear-cache-policy-v1','statement':'DELETE FROM agent_integrity_verifications','amendment_digest':policy['approved_amendment_digest']}),'target_identity_digest':inv['binding']['target_identity_digest'],'formal_roots_digest':'b'*64,'physical_database_identity_digest':physical_identity(raw),'observed':{'start':policy['now'],'end':policy['now']}}
        backend.projection_context=ProjectionExecutionContext(capture_context=ctx,capture_policy=policy,expected_context=context,budgets=policy['budgets'])
        receipt=project_quarantine(raw,target,context=context,backend=backend);self.assertEqual(_metadata(raw,10**7),before);self.assertEqual(receipt['cache_rows_before'],len(cache));self.assertEqual(receipt['cache_rows_after'],0);self.assertEqual(receipt['physical_database_identity_digest'],physical_identity(target));self.assertFalse(receipt['operational_ready']);self.assertGreater(receipt['unresolved_decision_count'],0)
        with closing(sqlite3.connect(target)) as db:
            self.assertEqual(db.execute('SELECT * FROM quarantined_databases ORDER BY path').fetchall(),sorted(decisions));self.assertEqual(db.execute('SELECT * FROM agent_integrity_verifications').fetchall(),[])
        with closing(sqlite3.connect(raw)) as db:self.assertEqual(db.execute('SELECT * FROM agent_integrity_verifications ORDER BY path').fetchall(),sorted(cache))
