"""Separate native S06 positive fixture: no inherited unresolved rows are cleared."""
from contextlib import closing
import hashlib,json,os,sqlite3,tempfile,subprocess
from pathlib import Path
from datetime import datetime,timezone,timedelta
from trasporto.integrity import SafeError,digest,exclusive_json
from trasporto.transport import _metadata,_run
from capture_fixtures import inputs
from s06_authority_fixtures import execution
from restore_fixtures import create_repositories

def genuine_s06_capture(self,root,release):
    from trasporto import capture as c
    from trasporto.capture_backends import OfficialCaptureBackend,_readback
    from trasporto.quarantine import QuarantineCaptureBackend,PROVIDER_ID
    from trasporto.inventory import inventory,physical_identity
    launcher=Path(os.environ['TRASPORTO_TEST_OPENCLAW']).resolve();node=Path(os.environ['TRASPORTO_TEST_NODE']).resolve()
    self.assertIn(release,('2026.10.5','2026.10.9'))
    root=Path(root).resolve();root.chmod(0o700)
    p,i,caps,policy=inputs(root,release=release);state=root/'source-state';workspace=root/'source-workspace';workspace.mkdir(mode=0o700);(workspace/'generated 雪.txt').write_text('genuine capture workspace\n');(workspace/'generated 雪.txt').chmod(0o640)
    for name in ('init-home','init-tmp'): (root/name).mkdir(mode=0o700)
    cfg={'gateway':{'mode':'local'},'agents':{'defaults':{'workspace':str(workspace)},'entries':{'demo':{}}}};exclusive_json(state/'openclaw.json',cfg)
    backend=OfficialCaptureBackend(runtime=node,launcher=launcher,runtime_sha256=_metadata(node,512*1024*1024)['sha256'],launcher_sha256=_metadata(launcher,8*1024*1024)['sha256'],release=release,profile_name='trasporto-s04-generated',source_state=state,config_path=state/'openclaw.json')
    env=backend.environment(root);env.update(HOME=str(root/'init-home'),OPENCLAW_HOME=str(root/'init-home'),TMPDIR=str(root/'init-tmp'))
    dist=launcher.parent/'dist'
    names={'2026.10.5':('openclaw-state-db-CfQljE20.mjs','openclaw-agent-db-5rzv0sa_.mjs','openclaw-agent-db-lifecycle-ZqXeNM4P.mjs','o'),'2026.10.9':('openclaw-state-db-BoNab8eI.mjs','openclaw-agent-db-DWI9Bgur.mjs','openclaw-agent-db-lifecycle-C9dal1XJ.mjs','s')}[release]
    modules=[dist/name for name in names[:3]]
    for path in modules:self.assertTrue(path.is_file())
    script=root/'initialize.mjs';script.write_text('import {openOpenClawStateDatabase,closeOpenClawStateDatabaseAsync} from '+json.dumps(modules[0].as_uri())+';\nimport {o as openAgent} from '+json.dumps(modules[1].as_uri())+';\nimport {'+names[3]+' as closeAgents} from '+json.dumps(modules[2].as_uri())+';\nconst g=openOpenClawStateDatabase({env:process.env});const a=openAgent({agentId:"demo",env:process.env});console.log(JSON.stringify({g:g.path,a:a.path}));await closeAgents();await closeOpenClawStateDatabaseAsync();\n')
    _run([node,script],root/'init-output',timeout=60,max_bytes=100000,env=env,cwd=root)
    globaldb=state/'state'/'openclaw.sqlite';agentdb=state/'agents'/'demo'/'agent'/'openclaw-agent.sqlite';quarantine=state/'state'/'openclaw-quarantine.sqlite'
    for path in (globaldb,agentdb,quarantine):self.assertTrue(path.is_file())
    with closing(sqlite3.connect(globaldb)) as db:
        db.execute('INSERT INTO config_machine_state(state_key,value_json,updated_at_ms) VALUES(?,?,?)',('trasporto.generated.marker','{"value":"global"}',123));db.commit()
    with closing(sqlite3.connect(agentdb)) as db:
        db.execute('PRAGMA foreign_keys=ON');key='agent:demo:main';sid='00000000-0000-4000-8000-000000000001'
        db.execute('INSERT INTO session_nodes(session_key,current_session_id,entry_json,entry_valid,updated_at) VALUES(?,?,?,?,?)',(key,sid,json.dumps({'sessionId':sid,'updatedAt':123}),1,123));db.execute('INSERT INTO session_windows(session_id,session_key,reason,created_at,updated_at) VALUES(?,?,?,?,?)',(sid,key,'initial',123,123));db.commit()
    with closing(sqlite3.connect(quarantine)) as db:
        # New fixture starts with zero decisions. The old historical fixture is unchanged.
        db.execute('INSERT INTO agent_integrity_verifications VALUES(?,?,?,?,?,?)',('/same/colliding/path','10','20',release,123,1));db.commit()
    for path in (globaldb,agentdb,quarantine):
        with closing(sqlite3.connect(path)) as db:db.execute('PRAGMA journal_mode=DELETE')
        path.chmod(0o600)
    # Every source object gets an explicit rule; no opaque unknown-DB policy.
    history=state/'history';history.mkdir(mode=0o750);history.chmod(0o750);(history/'Memory.md').write_bytes(('historical '+str(workspace)+'\n').encode());(history/'Memory.md').chmod(0o640);(history/'empty').mkdir(mode=0o750);(history/'empty').chmod(0o750);exclusive_json(state/'historical-receipt.json',{'agent_id':'demo','telegram_id':'fixture-channel-identity','source_workspace':str(workspace),'status':'historical-only'});sessions=workspace/'sessions';sessions.mkdir(mode=0o750);sessions.chmod(0o750);exclusive_json(sessions/'session.json',{'session_id':'00000000-0000-4000-8000-000000000001','historical_source':str(state)});(workspace/'outside-sentinel.txt').write_bytes(b'preserve fixture sentinel\x00\xff');(workspace/'outside-sentinel.txt').chmod(0o640)
    create_repositories(root, workspace)
    roots=[{'id':'state','source_path':str(state),'identity_receipt_digest':physical_identity(state)},{'id':'workspace','source_path':str(workspace),'identity_receipt_digest':physical_identity(workspace)}];p['source']['roots']=roots
    resources=[]
    for rid,base in [('state',state),('workspace',workspace)]:
        for number,path in enumerate(sorted(base.iterdir())):
            resources.append({'id':rid+'-base-'+str(number),'key':{'root_id':rid,'path':path.relative_to(base).as_posix()},'disposition':'non-db-base','required':True,'database_type':None,'agent_id':None,'provider_id':None})
    for dbid,path,kind,agent in [('global',globaldb,'global',None),('agent-demo',agentdb,'agent','demo'),('quarantine',quarantine,'quarantine-schema2',None)]:
        resources.append({'id':dbid,'key':{'root_id':'state','path':path.relative_to(state).as_posix()},'disposition':'native-db','required':True,'database_type':kind,'agent_id':agent,'provider_id':PROVIDER_ID if kind=='quarantine-schema2' else 'official-openclaw-v1'})
    resources=[r for r in resources if r['key'] not in [{'root_id':'workspace','path':'repo'},{'root_id':'workspace','path':'linked'}]]
    for name in ('repo','linked'):
        for suffix,disposition,required in [('', 'git-base', True),('/.git','discard',False)]:
            resources.append({'id':name+('-admin' if suffix else '-git'),'key':{'root_id':'workspace','path':name+suffix},'disposition':disposition,'required':required,'database_type':None,'agent_id':None,'provider_id':None})
    p['resources']=resources;policy['forbidden_roots']=[str(state),str(workspace)]
    now=datetime.now(timezone.utc);policy['now']=now.isoformat();policy['expires_at']=(now+timedelta(minutes=30)).isoformat();policy['budgets'].update(deadline_seconds=600,max_age_seconds=1800,max_rows=100000,max_depth=64,max_source_bytes=256*1024*1024,max_artifact_bytes=256*1024*1024,max_scratch_bytes=1024*1024*1024,max_memory_bytes=4*1024**3,max_command_bytes=8*1024*1024,max_database_pages=100000,max_page_work=1000000)
    audit_policy={'schema':'generated-freeze-audit-policy-v1','release':release,'source_config':str(state/'openclaw.json'),'config_sha256':_metadata(state/'openclaw.json',1000000)['sha256'],'output_parents':[str(root/'capture-output'),str(root/'bootstrap-output')],'allowed_backup_kinds':['sqlite-snapshot','archive'],'max_new_backup_rows':6,'config_health_max_rows':1,'started_at':policy['now'],'expires_at':policy['expires_at']}
    i['binding']['freeze']['policy_digest']=digest(audit_policy)
    i['binding']['freeze']['provenance_digest']=digest({'scope':'generated-closed-initial-baseline-not-live-atomic-DB-hash','quarantine':_metadata(quarantine,policy['budgets']['max_source_bytes']),'config':_metadata(state/'openclaw.json',1000000),'audit_policy':audit_policy})
    exclusive_json(root/'freeze-audit-policy.json',audit_policy)
    ctx,store=execution(root,i,policy,target_node=node,target_entry=launcher,target_sha=backend.runtime_hash);ctx.clock=lambda:datetime.now(timezone.utc).isoformat();binding=i['binding'];i=inventory(p,binding=binding,policy=policy)
    # Separate source side-effect observation. Native/archive CLI is allowed
    # bounded audit records only; the quarantine provider is byte-read-only.
    qbefore=quarantine.read_bytes();baseline={}
    def rows(path):
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro&cache=private',uri=True)) as db:
            data={}
            for (name,) in db.execute("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name"):
                data[name]=sorted(repr(row) for row in db.execute('SELECT * FROM "'+name.replace('"','""')+'"'))
            return data
    for path in (globaldb,agentdb):baseline[str(path)]=rows(path)
    def observer(expected,phase):
        if phase!='initial':
            self.assertEqual(qbefore,quarantine.read_bytes())
            self.assertEqual(baseline[str(agentdb)],rows(agentdb))
            current=rows(globaldb);old=baseline[str(globaldb)]
            for name in old:
                if name not in ('backup_runs','config_health_entries'):self.assertEqual(old[name],current[name],name)
            self.assertLessEqual(len(current['backup_runs'])-len(old['backup_runs']),audit_policy['max_new_backup_rows'])
            self.assertLessEqual(len(current['config_health_entries']),1)
            from trasporto.integrity import contains
            earliest=int(now.timestamp()*1000);latest=int(datetime.now(timezone.utc).timestamp()*1000)+1000
            with closing(sqlite3.connect(globaldb.as_uri()+'?mode=ro&cache=private',uri=True)) as conn:
                for ident,created,path,status,raw in conn.execute('SELECT * FROM backup_runs'):
                    self.assertRegex(ident,r'^[0-9a-f-]{36}$');self.assertGreaterEqual(created,earliest);self.assertLessEqual(created,latest);self.assertEqual(status,'ok')
                    path=Path(path);self.assertTrue(any(contains(parent,path,strict=True) for parent in audit_policy['output_parents']))
                    obj=json.loads(raw);self.assertIn(obj,({'kind':'sqlite-snapshot'},{'kind':'archive'}))
                    if obj['kind']=='archive':self.assertEqual(path.name,'official-archive.tar.gz')
                    else:self.assertIn(path.parent.name,('native-global','native-agent-demo'))
                for configpath,good,promoted,suspicious,updated in conn.execute('SELECT * FROM config_health_entries'):
                    self.assertEqual(configpath,str(state/'openclaw.json'));self.assertIsNone(promoted);self.assertIsNone(suspicious);self.assertGreaterEqual(updated,earliest);self.assertLessEqual(updated,latest)
                    info=json.loads(good);self.assertEqual(set(info),{'hash','bytes','mtimeMs','ctimeMs','dev','ino','mode','nlink','uid','gid','hasMeta','gatewayMode','observedAt'})
                    self.assertEqual(info['hash'],audit_policy['config_sha256']);self.assertEqual(info['bytes'],(state/'openclaw.json').stat().st_size);self.assertEqual(info['dev'],str((state/'openclaw.json').stat().st_dev));self.assertEqual(info['ino'],str((state/'openclaw.json').stat().st_ino));self.assertEqual(info['mode'],0o600);self.assertEqual(info['nlink'],1);self.assertFalse(info['hasMeta']);self.assertEqual(info['gatewayMode'],'local')

        return {'binding':expected,'observed':{'start':ctx.clock(),'end':ctx.clock()},'provenance_digest':expected['freeze']['provenance_digest']}
    ctx.freeze_observer=observer
    qbackend=QuarantineCaptureBackend(trusted_source_root=quarantine.parent,expected_root_identity=physical_identity(quarantine.parent),expected_source_identity=physical_identity(quarantine),release=release,namespace_guard=ctx.namespace_guard)
    origin={'schema':'generated-capture-installed-origin-v1','release':release,'module':str(Path(c.__file__).resolve()),'module_sha256':_metadata(Path(c.__file__).resolve(),8*1024*1024)['sha256'],'tools':{'runtime':_metadata(node,512*1024*1024),'launcher':_metadata(launcher,8*1024*1024)},'initializer_modules':{path.name:_metadata(path,8*1024*1024) for path in modules},'scope':'genuine-generated-only-no-live-input','platform_contracts':{'official':backend.platform_contract,'quarantine':qbackend.platform_contract},'module_hashes':{path.name:_metadata(path,8*1024*1024) for path in Path(c.__file__).resolve().parent.glob('*.py')}}
    exclusive_json(root/'origin.json',origin);originfile={'path':'origin.json',**_metadata(root/'origin.json',8*1024*1024)}
    caps[0].update(backend_code_sha256=backend.code_sha256,environment_digest=backend.environment_digest,platform_contract_digest=backend.platform_contract_digest,capability_receipt=originfile,observed={'start':policy['now'],'end':policy['now']},expires_at=policy['expires_at'])
    qcap=dict(caps[0],provider_id=PROVIDER_ID,backend_code_sha256=qbackend.code_sha256,environment_digest=qbackend.environment_digest,platform_contract_digest=qbackend.platform_contract_digest,allowed_actions=['quarantine-capture','quarantine-verify','quarantine-restore'],approved_amendment_digest=policy['approved_amendment_digest']);caps.append(qcap);policy['accepted_capability_digests']=[originfile['sha256']]
    backends={'official-openclaw-v1':backend,PROVIDER_ID:qbackend,'execution_context':ctx}
    if release=='2026.10.9':
        # Candidate shape cannot execute through the admitted-plan API yet.
        blocked=c.plan_capture(p,i,capabilities=caps,policy=policy);self.assertIn('profile-version-unaccepted',blocked['blockers'])
        with self.assertRaises(SafeError):c.capture_layers(blocked,trusted_plan_digest=digest(blocked),backends=backends)
        self.assertFalse(Path(policy['output_root']).exists())
        # Exercise the fixed low-level backend interfaces directly in a
        # separate generated-only lab BEFORE admitting a profile2 plan.
        # No capture-set or authority promotion is created by this bootstrap.
        import copy
        from trasporto.capture_backends import derive_non_db
        from trasporto.coverage import reconcile_layers
        bootstrap=copy.deepcopy(blocked);bootstrap['output_root']=str(root/'bootstrap-output');bootstrap['audit_root']=str(root/'bootstrap-audit')
        bootstrap['inputs']['policy'].update(output_root=bootstrap['output_root'],audit_root=bootstrap['audit_root'])
        run=c._start_capture(bootstrap,backends,ctx);nativeentries=[];nativepayloads=[]
        for requirement in blocked['requirements']:
            provider=backends[requirement['provider_id']];captured=provider.capture_database(requirement,run);verified=provider.verify_database(captured,run);self.assertTrue(verified['readback']['checks']['content_readback_ok']);db=captured['database'];e=next(e for e in i['entries'] if e['key']==db['key']);a=captured['artifact'];nativepayloads.append(a)
            nativeentries.append({'key':db['key'],'kind':'file','bytes':a['bytes'],'mode':e['mode'],'sha256':a['sha256'],'payload_path':a['path'],'link_target':None,'source_archive_member':None,'authority':'packet-native-sqlite-generation','database_id':db['database_id'],'base_entry_sha256':None,'policy_rule_id':e['policy_rule_id']})
        generation=run.write('bootstrap-native.json',{'scope':'generated-low-level-integration-not-capture-set','binding':binding,'artifacts':nativepayloads})
        archive=backend.create_archive(run);backend.verify_archive(archive,run);backend.restore_archive_audit(archive,run)
        original=json.loads((run.audit_root/archive['created']['archiveRoot']/'manifest.json').read_text())
        semantic,_,_=derive_non_db(original,run,native_generation_sha256=generation['sha256'],archive_sha256=archive['artifact']['sha256'])
        native={'schema':'trasporto-layer-manifest-v1','binding':binding,'layer_id':'native-sqlite','kind':'native-sqlite','sequence':0,'native_generation_sha256':generation['sha256'],'official_archive_sha256':None,'entry_manifest_digest':digest(nativeentries),'entries':nativeentries,'payloads':nativepayloads,'state':'raw_audit_only'}
        coverage=reconcile_layers(i,[native,semantic],policy=bootstrap['inputs']['policy']);self.assertTrue(coverage['source_coverage_complete']);observer(binding,'after-bootstrap')
        compatibility=run.write('package-compatibility.json',{'schema':'generated-installed-capture-compatibility-v1','origin':origin,'native_databases':3,'independent_native_verify_and_fresh_restore':True,'official_archive_verified_and_audit_restored':True,'semantic_source_coverage':coverage,'activation_allowed':False,'writers_started':[]})
        compatibility['path']='bootstrap-output/'+compatibility['path']
        for cap in caps:cap['package_compatibility_receipt']=compatibility
        p['compatibility_receipts']=[compatibility];policy['accepted_compatibility_digests']=[compatibility['sha256']]
        for dbid,path in [('global',globaldb),('agent-demo',agentdb)]:
            for suffix in ('-wal','-shm','-journal'):
                side=Path(str(path)+suffix)
                if side.exists():p['resources'].append({'id':dbid+suffix,'key':{'root_id':'state','path':side.relative_to(state).as_posix()},'disposition':'discard','required':False,'database_type':None,'agent_id':None,'provider_id':None})
        i=inventory(p,binding=binding,policy=policy)

    plan=c.plan_capture(p,i,capabilities=caps,policy=policy);self.assertEqual(plan['blockers'],[]);head=store.read_current()['head']
    result=c.capture_layers(plan,trusted_plan_digest=digest(plan),backends=backends)
    self.assertFalse(result['committed']);self.assertEqual(store.read_current()['head'],head)
    coverage=c.verify_capture_set(result['manifest'],trusted_digest=result['manifest_sha256'],files=policy['output_root'],binding=binding,policy=policy)
    self.assertTrue(coverage['source_coverage_complete']);self.assertFalse(coverage['activation_allowed']);self.assertEqual(qbefore,quarantine.read_bytes())
    generation=json.loads((Path(policy['output_root'])/'native-generation.json').read_text());self.assertEqual(len(generation['entries']),3)
    for e in generation['entries']:
        verification=json.loads((Path(policy['output_root'])/e['verification']['path']).read_text());self.assertTrue(verification['readback']['checks']['content_readback_ok'])
    origin.update(result_manifest_sha256=result['manifest_sha256'],source_coverage_complete=True,activation_allowed=False,writers_started=[],native_databases=3,unexpected_skips=0)
    exclusive_json(root/'integration-receipt.json',origin)
    return {'profile':p,'inventory':i,'capture_plan':plan,'capture_policy':policy,'capture_result':result,'backends':backends,'context':ctx,'store':store,'root':root,'source_quarantine':qbefore}


def native_restore(self,root,release):
    import copy
    
    from trasporto.git_restore import GitBackend,capture_repositories,CONFIG_POLICY,tool_metadata
    from trasporto.layers import AgeBackend,seal_layers
    from trasporto.restore import RestoreExecutionContext,plan_restore,restore_layers,COMPONENTS
    root=Path(root).resolve();root.chmod(0o700)
    print('RESTORE_PHASE genuine-capture',flush=True);f=genuine_s06_capture(self,root,release);p=copy.deepcopy(f['profile']);inv=f['inventory'];cp=f['capture_policy'];binding=cp['binding'];ctx=f['context'];b=cp['budgets'];origin=f['store'].read_current()['head']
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
    result=restore_layers(plan,trusted_plan_digest=digest(plan),backends={**{k:v for k,v in f['backends'].items() if k!='execution_context'},'execution_context':rc,'git-local-v1':git,'age-native-v1':age})
    return dict(original=f,profile=p,inventory=inv,capture_policy=cp,plan=plan,result=result,git=git,supplement=supplement,root=root,origin=origin,key=key,keyhash=keyhash,outside=outside)

def native_environment(f):
 """Native Node SQLite/provenance; the four context bindings remain inert fixtures."""
 import copy
 from s06_fixtures import environment_fixture
 from trasporto.integrity import canonical
 x=environment_fixture(f);node=Path(f.machine_profile['wrapper_selection']['target_node']);entry=Path(f.machine_profile['wrapper_selection']['target_entry']);package=entry.parent/'package.json';pkg=json.loads(package.read_text());script=f.root/'node-sqlite-proof.mjs';script.write_text('import{DatabaseSync}from"node:sqlite";const d=new DatabaseSync(":memory:");d.exec("CREATE TABLE proof(v INTEGER);INSERT INTO proof VALUES(7)");console.log(JSON.stringify({node:process.versions.node,arch:process.arch,sqlite:process.versions.sqlite,rows:d.prepare("SELECT v FROM proof").all()}));d.close();\n');_run([node,script],f.root/'node-sqlite-proof.json',timeout=60,max_bytes=100000,env={'HOME':str(f.root/'target-home'),'TMPDIR':str(f.root),'PATH':os.defpath},cwd=f.root);probe=json.loads((f.root/'node-sqlite-proof.json').read_text());assert probe['rows']==[{'v':7}];now=f.context.clock();old_to_new={};tools={'node':(node,_metadata(node,256*1024*1024)['sha256'],probe['node']),'openclaw':(entry,_metadata(entry,8*1024*1024)['sha256'],pkg['version'])};arch={'x64':'x86_64','arm64':'arm64'}[probe['arch']];package_hash=_metadata(package,8*1024*1024)['sha256'];provenance=digest({'package':package_hash,'probe':probe,'tools':{k:v[1] for k,v in tools.items()}})
 for lock in (x.source,x.target):
  lock['architecture']=arch;lock['observed_at']=now
  for r in lock['resources']:
   r['architecture']=arch
   if r['resource_id'] in tools:
    path,h,version=tools[r['resource_id']];r.update(version=version,install_source='exact-selected-local-release',source_revision=pkg['version'],build_manifest_digest=provenance,toolchain_digest=digest(probe),lock_digests=[package_hash]);r['resolution_chain']=[{'path':str(path),'kind':'file','sha256':h,'architecture':arch}]
   else:
    for hop in r['resolution_chain']:hop['architecture']=arch
 for p in x.proofs:
  old=digest(p);p.update(architecture=arch,observed_at=now,source_release=pkg['version'],target_release=pkg['version']);payload=p['payload'];rid=payload.get('resource_id');subject_resource=next((r for lock in (x.source,x.target) for r in lock['resources'] if digest({'resource_id':r['resource_id'],'host_identity_digest':lock['host_identity_digest']})==p['subject_digest'] or p['kind']=='context' and digest({'resource_id':r['resource_id'],'host_identity_digest':lock['host_identity_digest'],'context':payload['context']})==p['subject_digest']),None)
  if subject_resource and subject_resource['resource_id'] in tools:
   rid=subject_resource['resource_id'];path,h,version=tools[rid];p['tool_digests']=[h]
   if p['kind']=='context':payload.update(exact_argv=[str(path)],resolved_file_sha256=h)
   elif p['kind']=='provenance':payload.update(install_source='exact-selected-local-release',source_revision=pkg['version'],build_manifest_digest=provenance,toolchain_digest=digest(probe),lock_digests=[package_hash])
   elif p['kind']=='node-capability':payload.update(node_version=probe['node'],engines=pkg['engines']['node'],sqlite_builtin=True,package_sha256=tools['openclaw'][1],capability_receipt_sha256=digest(probe));p['tool_digests']=[tools['node'][1],tools['openclaw'][1]]
  old_to_new[old]=p
 for lock in (x.source,x.target):
  for r in lock['resources']:
   for ref in r['capability_evidence']:
    p=old_to_new[ref['sha256']];ref.update(sha256=digest(p),observed_at=now)
   for c in r['context_results']:
    p=old_to_new[c['evidence_digest']];c.update(evidence_digest=digest(p),resolved_file_sha256=p['payload']['resolved_file_sha256'])
 x.policy.update(source_lock_digest=digest(x.source),target_lock_digest=digest(x.target),toolset_digest=digest([r['resolution_chain'] for r in x.target['resources']]),accepted_evidence_digests=[digest(p) for p in x.proofs])
 for v in x.policy['version_policies']:
  r=next(r for r in x.target['resources'] if r['resource_id']==v['resource_id']);v.update(source_release=r['version'],target_release=r['version'],accepted_target_tool_digests=[r['resolution_chain'][-1]['sha256']])
 return x

def native_materialization_fixture(self,root,release):
 import copy
 from types import SimpleNamespace
 from trasporto.integrity import canonical
 from trasporto.inventory import physical_identity
 from s06_fixtures import materialization_from_restored
 n=native_restore(self,root,release);root=n['root'];binding=n['capture_policy']['binding'];fs=digest({'device':root.stat().st_dev});refs={'binding':binding,'packet_digest':binding['packet']['sha256'],'capture_set_digest':n['plan']['inputs']['policy']['trusted_capture_set_sha256'],'checkpoint_digest':binding['checkpoint_digest'],'freeze_policy_digest':binding['freeze']['policy_digest'],'freeze_watermark_digest':digest(binding['freeze']['watermark'])};sources=[];finals=[]
 for r in n['inventory']['roots']:
  source=Path(r['source_path']);parent=root/('formal-'+r['id']);parent.mkdir(mode=0o700);final=parent/'runtime'
  def physical(p,host):return {'root_id':r['id'],'path':str(p),'host_identity_digest':host,'filesystem_id':fs,'parent_identity_digest':physical_identity(p.parent),'expected_identity_digest':physical_identity(p) if p.exists() else None}
  sources.append(physical(source,binding['source_identity_digest']));finals.append(physical(final,binding['target_identity_digest']))
 budget=dict(max_document_bytes=8*1024**2,max_depth=64,max_items=100000,max_path_bytes=4096,max_total_input_bytes=64*1024**2,max_output_bytes=256*1024**2,max_scratch_bytes=1024**3,max_memory_bytes=4*1024**3,max_log_bytes=8*1024**2,total_seconds=600,command_seconds=60,max_clock_skew_seconds=30,freshness_seconds=1800);raw=(root/'restored/state/openclaw.json').read_bytes();value=json.loads(raw);documents=[{'document_id':'config','root_id':'state','relative_path':'openclaw.json','kind':'current-config-json','bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'content':value}];rules=[{'rule_id':'workspace','document_id':'config','pointer':'/agents/defaults/workspace','source_root_id':'workspace','target_root_id':'workspace','before_document_sha256':hashlib.sha256(raw).hexdigest(),'before_value_sha256':digest(value['agents']['defaults']['workspace']),'after_kind':'physical-root-path'}];profile={'wrapper_selection':{'source_home':str(root/'source-home'),'target_home':str(root/'target-home'),'target_node':str(Path(os.environ['TRASPORTO_TEST_NODE']).resolve()),'target_entry':str(Path(os.environ['TRASPORTO_TEST_OPENCLAW']).resolve())},'schema':'trasporto-machine-profile-v1','binding_refs':refs,'source_roots':sources,'final_roots':finals,'protected_entries':[{'root_id':'state','relative_path':'history/Memory.md','sha256':hashlib.sha256((root/'restored/state/history/Memory.md').read_bytes()).hexdigest(),'kind':'memory'}],'stable_identity_fields':[{'document_id':'config','pointer':'/agents/entries/demo','before_value_sha256':digest(value['agents']['entries']['demo'])}],'preserved_paths':[],'critical_documents':['config'],'budgets':budget,'expires_at':n['capture_policy']['expires_at']};files=[]
 for name,data in [('selected-plan.json',n['plan']),('selected-result.json',n['result'])]:
  p=root/name;p.write_bytes(canonical(data)+b'\n');files.append({'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
 for p in (root/'restored').rglob('*'):
  if p.is_symlink() or p.is_file():files.append({'path':str(p),'sha256':hashlib.sha256(os.readlink(p).encode() if p.is_symlink() else p.read_bytes()).hexdigest()})
 sandbox=root/'derived-area';sandbox.mkdir(mode=0o700);f=SimpleNamespace(root=root,documents=documents,rules=rules,machine_profile=profile,context=n['original']['context'],store=n['original']['store'],capture_policy=n['capture_policy'],restore_plan=n['plan'],restore_result=n['result'],trusted_files=files,sandbox=sandbox,output=sandbox/'derived',original=n['original'],git=n['git'],native=n);f.selected_environment=native_environment(f);return materialization_from_restored(f,root_count=len(finals))
