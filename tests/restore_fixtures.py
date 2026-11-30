"""Genuine generated fixture; official initialization is test-only, never runtime."""
from contextlib import closing
import hashlib,json,os,sqlite3,tempfile,subprocess
from pathlib import Path
from datetime import datetime,timezone,timedelta
from trasporto.integrity import SafeError,digest,exclusive_json
from trasporto.transport import _metadata,_run
from capture_fixtures import inputs,execution

def create_repositories(root,workspace):
    git=Path(os.environ['TRASPORTO_TEST_GIT']).resolve();home=root/'git-home';home.mkdir(mode=0o700);tmp=root/'git-tmp';tmp.mkdir(mode=0o700)
    env={'HOME':str(home),'TMPDIR':str(tmp),'PATH':os.defpath,'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','GIT_OPTIONAL_LOCKS':'0','GIT_AUTHOR_NAME':'Trasporto Contributors','GIT_AUTHOR_EMAIL':'contributors@trasporto.invalid','GIT_COMMITTER_NAME':'Trasporto Contributors','GIT_COMMITTER_EMAIL':'contributors@trasporto.invalid'}
    def call(*args,cwd=workspace):
        subprocess.run([str(git),'-c','core.hooksPath=/dev/null','-c','credential.helper=','-c','protocol.allow=never',*args],cwd=cwd,env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    repo=workspace/'repo';call('init','-b','main',str(repo))
    (repo/'binary 雪.bin').write_bytes(bytes(range(256))*8);(repo/'gone.txt').write_text('delete me\n');(repo/'mode.txt').write_text('mode\n');(repo/'mode.txt').chmod(0o751);(repo/'gone-staged.txt').write_text('staged deletion\n');(repo/'stage-mode.sh').write_text('mode transition\n');(repo/'stage-mode.sh').chmod(0o644)
    call('add','--all',cwd=repo);call('commit','-m','generated baseline',cwd=repo);call('branch','feature',cwd=repo);call('tag','v1',cwd=repo)
    call('worktree','add',str(workspace/'linked'),'feature',cwd=repo);linked=workspace/'linked';(linked/'local 雪.txt').write_text('local only history\n');call('add','--all',cwd=linked);call('commit','-m','local-only generated',cwd=linked);call('branch','localonly',cwd=linked);call('checkout','--detach',cwd=linked)
    call('remote','add','origin','https://example.invalid/generated.git',cwd=repo)
    oid=subprocess.check_output([str(git),'-C',str(repo),'rev-parse','main'],env=env,text=True).strip();call('update-ref','refs/remotes/origin/main',oid,cwd=repo);call('config','branch.main.remote','origin',cwd=repo);call('config','branch.main.merge','refs/heads/main',cwd=repo);call('symbolic-ref','refs/remotes/origin/HEAD','refs/remotes/origin/main',cwd=repo)
    (repo/'binary 雪.bin').write_bytes(b'\x00STAGED'+bytes(range(256))*8);call('add','binary 雪.bin',cwd=repo);(repo/'binary 雪.bin').write_bytes(b'\x00UNSTAGED'+bytes(range(255,-1,-1))*8);(repo/'binary 雪.bin').chmod(0o640)
    (repo/'added later.txt').write_text('staged addition\n');call('add','added later.txt',cwd=repo);(repo/'added later.txt').write_text('unstaged after addition\n');call('rm','gone-staged.txt',cwd=repo);(repo/'stage-mode.sh').chmod(0o751);call('add','stage-mode.sh',cwd=repo)
    (repo/'gone.txt').unlink();(repo/'untracked 空.bin').write_bytes(b'\x00untracked\xff');(repo/'empty').mkdir(mode=0o750);(repo/'empty-file').touch();(repo/'empty-file').chmod(0o600)
    (linked/'local 雪.txt').write_text('dirty detached\n');(linked/'untracked').write_bytes(b'linked bytes')

def genuine_capture(self,root,release):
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
        db.execute('INSERT INTO quarantined_databases VALUES(?,?,?,?,?,?)',('/historical/missing 雪','agent','reason preserved',123,None,'old-generation'));db.execute('INSERT INTO agent_integrity_verifications VALUES(?,?,?,?,?,?)',('/same/colliding/path','10','20',release,123,1));db.commit()
    for path in (globaldb,agentdb,quarantine):
        with closing(sqlite3.connect(path)) as db:db.execute('PRAGMA journal_mode=DELETE')
        path.chmod(0o600)
    # Every source object gets an explicit rule; no opaque unknown-DB policy.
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
    ctx,store=execution(root,i,policy);ctx.clock=lambda:datetime.now(timezone.utc).isoformat();binding=i['binding'];i=inventory(p,binding=binding,policy=policy)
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
