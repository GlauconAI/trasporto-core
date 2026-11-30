from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from trasporto.integrity import SafeError

class NativePlans(unittest.TestCase):
    def test_fixed_native_argv_no_service_or_arbitrary_tail(self):
        from trasporto import openclaw
        planner=getattr(openclaw,'capture_command_plan',None)
        if planner is None:self.fail('missing S04 API')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();kw={'runtime':str(root/'node'),'launcher':str(root/'openclaw.mjs'),'profile_name':'generated','protected_roots':[str(root/'source')],'environment':{'HOME':str(root/'home')}}
            a=planner('sqlite-create-global',repository=str(root/'repo'),**kw)
            self.assertEqual(a['argv'][4:],['backup','sqlite','create','--global','--repository',str(root/'repo'),'--json'])
            a=planner('sqlite-create-agent',agent_id='demo',repository=str(root/'repo'),**kw)
            self.assertIn('--agent',a['argv'])
            for action in ['gateway-start','anything','quarantine-capture']:
                with self.assertRaises(SafeError):planner(action,**kw)
            with self.assertRaises(SafeError):planner('sqlite-create-global',agent_id='demo',repository=str(root/'repo'),**kw)
            with self.assertRaises(SafeError):planner('sqlite-create-agent',repository=str(root/'repo'),**kw)
            with self.assertRaises(SafeError):planner('archive-audit-restore',artifact=str(root/'a'),target=str(root/'source'/'bad'),**kw)
    def test_verify_scratch_and_fresh_restore_target(self):
        from trasporto import openclaw
        planner=getattr(openclaw,'capture_command_plan',None)
        if planner is None:self.fail('missing S04 API')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();kw={'runtime':str(root/'node'),'launcher':str(root/'openclaw.mjs'),'profile_name':'generated','protected_roots':[str(root/'source')],'environment':{}}
            (root/'scratch').mkdir(mode=0o700)
            a=planner('sqlite-verify',artifact=str(root/'snapshot'),scratch=str(root/'scratch'),**kw)
            self.assertEqual(a['argv'][4:],['backup','sqlite','verify',str(root/'snapshot'),'--scratch',str(root/'scratch'),'--json'])
            target=root/'restored';target.write_text('preexisting')
            with self.assertRaises(SafeError):planner('sqlite-restore',artifact=str(root/'snapshot'),target=str(target),**kw)

class OfficialBackend(unittest.TestCase):
    def api(self):
        try:from trasporto import capture_backends
        except ImportError:self.fail('missing S04 API')
        return capture_backends
    def test_environment_and_pinned_identity(self):
        import sys,hashlib,os
        from capture_fixtures import inputs
        from unittest.mock import patch
        m=self.api()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);launcher=root/'fake.py';launcher.write_text('print("fake")')
            args={'runtime':Path(sys.executable).resolve(),'launcher':launcher,'runtime_sha256':hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),'launcher_sha256':hashlib.sha256(launcher.read_bytes()).hexdigest(),'release':'2026.10.5','profile_name':'generated','source_state':root/'source-state','config_path':root/'source-state'/'openclaw.json'}
            backend=m.OfficialCaptureBackend(**args)
            with patch.dict(os.environ,{'NODE_OPTIONS':'secret','AWS_SECRET_ACCESS_KEY':'secret','OPENCLAW_GATEWAY_URL':'secret'}):
                env=backend.environment(root)
                self.assertNotIn('NODE_OPTIONS',env);self.assertNotIn('AWS_SECRET_ACCESS_KEY',env);self.assertNotIn('OPENCLAW_GATEWAY_URL',env)
            launcher.write_text('changed')
            with self.assertRaises(SafeError):backend.check_identity()
            args['runtime_sha256']='f'*64
            with self.assertRaises(SafeError):m.OfficialCaptureBackend(**args)
    def test_process_deadline_output_and_descendant_pipe_bounds(self):
        import sys,time
        from capture_fixtures import inputs
        m=self.api()
        for body,limit in [('print("x"*10000)',100),('import time;time.sleep(10)',10000),('import subprocess,sys;subprocess.Popen([sys.executable,"-c","import time;time.sleep(10)"])',10000)]:
            with tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();p,i,c,policy=inputs(root);script=root/'fake.py';script.write_text(body);b=policy['budgets'];b['deadline_seconds']=1;b['max_command_bytes']=limit
                started=time.monotonic()
                with self.assertRaises(SafeError):m.run_bounded([sys.executable,str(script)],root/'out',environment={'PATH':'/usr/bin:/bin'},cwd=root,budgets=b,scratch_root=root)
                self.assertLess(time.monotonic()-started,4)

class SemanticDerivation(unittest.TestCase):
    def test_explicit_asset_mapping_and_unknown_hidden_database(self):
        from trasporto import capture_backends as m
        if not hasattr(m,'derive_non_db'):self.fail('missing S04 API')
        from capture_fixtures import inputs,H
        import json,copy
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root)
            from trasporto.inventory import inventory
            i=inventory(p,binding=i['binding'],policy=policy)
            audit=root/'audit';audit.mkdir();assets=audit/'bundle'/'payload';assets.mkdir(parents=True);(assets/'note.txt').write_bytes((root/'source-state'/'note.txt').read_bytes());(assets/'note.txt').chmod(0o600)
            manifest={'schemaVersion':1,'runtimeVersion':'2026.10.5','archiveRoot':'bundle','assets':[{'kind':'state','sourcePath':str(root/'source-state'),'archivePath':'bundle/payload'}],'sqliteSnapshots':[],'externalSymbolicLinks':[]}
            path=audit/'bundle'/'manifest.json';path.write_text(json.dumps(manifest))
            class Context:
                audit_root=audit
                output_root=root/'out'
                inventory=i
                budgets=policy['budgets']
                release='2026.10.5'
                def tick(self):pass
                def file(self,path):
                    from trasporto.transport import _metadata
                    return {'path':str(path.relative_to(self.output_root)),**_metadata(path,1000000)}
                def directory(self,name):path=self.output_root/name;path.mkdir(mode=0o700);return path
                def write(self,name,value):
                    from trasporto.integrity import exclusive_json
                    path=self.output_root/name;exclusive_json(path,value);return self.file(path)
            ctx=Context();ctx.output_root.mkdir(mode=0o700)
            layer,official,materialized=m.derive_non_db(manifest,ctx,native_generation_sha256=H,archive_sha256=H)
            self.assertEqual(layer['entries'][0]['key'],i['entries'][0]['key']);self.assertEqual(layer['entries'][0]['source_archive_member'],'bundle/payload/note.txt')
            import sqlite3
            with closing(sqlite3.connect(assets/'hidden.txt')) as db:db.execute('CREATE TABLE x(a)')
            with self.assertRaisesRegex(SafeError,'unknown-database'):m.derive_non_db(manifest,ctx,native_generation_sha256=H,archive_sha256=H)

class ReadbackWorker(unittest.TestCase):
    def test_owner_readback_worker_refuses_wrong_role_and_memory_bound(self):
        from trasporto import capture_backends as m
        if not hasattr(m,'readback_database'):self.fail('missing S04 API')
        from capture_fixtures import inputs,H
        from contextlib import closing
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root);path=root/'fake-owner.sqlite'
            with closing(sqlite3.connect(path)) as db:db.executescript("CREATE TABLE schema_meta(role TEXT,schema_version INTEGER,agent_id TEXT);INSERT INTO schema_meta VALUES('agent',20,NULL);PRAGMA user_version=20;")
            db={'database_id':'global','key':{'root_id':'state','path':'state/openclaw.sqlite'},'database_type':'global','agent_id':None,'provider_id':'official-openclaw-v1','schema_contract_digest':H,'required':True}
            with self.assertRaises(SafeError):m.readback_database(path,db,budgets=policy['budgets'],scratch_root=root)
            policy['budgets'].update(max_memory_bytes=4*1024*1024,max_row_bytes=1024)
            with self.assertRaises(SafeError):m.readback_database(path,db,budgets=policy['budgets'],scratch_root=root)

class FixedBackendFailures(unittest.TestCase):
    def test_native_manifest_size_field_and_malformed_hash_refuse(self):
        from trasporto.capture_backends import _official_manifest
        import copy
        db={'database_type':'global','agent_id':None};raw={'schemaVersion':1,'snapshotId':'snapshot-one','createdAt':'2026-11-12T12:00:00Z','database':{'role':'global','basename':'openclaw.sqlite','userVersion':20},'artifact':{'path':'database.sqlite','sha256':'a'*64,'sizeBytes':1}}
        self.assertEqual(_official_manifest(raw,db),raw)
        for fault in (None,True,1,[],'wrong'):
            changed=copy.deepcopy(raw);changed['artifact']['sha256']=fault
            with self.subTest(fault=fault),self.assertRaises(SafeError):_official_manifest(changed,db)
        changed=copy.deepcopy(raw);changed['artifact']['bytes']=changed['artifact'].pop('sizeBytes')
        with self.assertRaises(SafeError):_official_manifest(changed,db)
    def test_per_file_kernel_bound_refuses_oversized_child_artifact(self):
        from trasporto.capture_backends import run_bounded
        from capture_fixtures import inputs
        import sys
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);script=root/'fake.py';script.write_text('from pathlib import Path\nPath("large").write_bytes(b"x"*2000000)\n')
            b=policy['budgets'];b['max_artifact_bytes']=1024;b['max_scratch_bytes']=4000000
            with self.assertRaises(SafeError):run_bounded([sys.executable,str(script)],root/'out',environment={'PATH':'/usr/bin:/bin'},cwd=root,budgets=b,scratch_root=root)

class PlatformContract(unittest.TestCase):
    def test_stronger_unavailable_memory_contract_cannot_be_substituted(self):
        from trasporto.capture_backends import OfficialCaptureBackend
        from trasporto.transport import _metadata
        from capture_fixtures import inputs
        import sys
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,caps,policy=inputs(root);launcher=root/'fake.py';launcher.write_text('unit fixture')
            backend=OfficialCaptureBackend(runtime=Path(sys.executable).resolve(),launcher=launcher,runtime_sha256=_metadata(Path(sys.executable).resolve(),512*1024*1024)['sha256'],launcher_sha256=_metadata(launcher,1000000)['sha256'],release='2026.10.5',profile_name='generated',source_state=root/'source-state',config_path=root/'source-state'/'openclaw.json')
            if not hasattr(backend,'check_capability'):self.fail('missing S04 API')
            cap=caps[0];cap.update(backend_code_sha256=backend.code_sha256,environment_digest=backend.environment_digest,platform_contract_digest=backend.platform_contract_digest)
            backend.check_capability(cap)
            self.assertEqual(backend.platform_contract['memory_enforcement'],'sampled-rss-watchdog')
            cap['platform_contract_digest']='f'*64
            with self.assertRaises(SafeError):backend.check_capability(cap)
