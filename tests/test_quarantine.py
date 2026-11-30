from contextlib import closing
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from trasporto.integrity import SafeError
from capture_fixtures import inputs,quarantine_fixture

class Quarantine(unittest.TestCase):
    def api(self):
        try:from trasporto import quarantine
        except ImportError:self.fail('missing S04 API')
        return quarantine
    def options(self,q,root,source,policy):
        from trasporto.inventory import physical_identity
        return {'trusted_source_root':source.parent,'expected_root_identity':physical_identity(source.parent),'expected_source_identity':physical_identity(source),'release':'2026.10.5','budgets':policy['budgets'],'namespace_guard':lambda path,identity,phase: self.assertEqual(identity,physical_identity(path))}
    def test_raw_both_tables_all_rows_readback_and_no_source_side_effects(self):
        q=self.api()
        import sqlite3,hashlib
        for release in ['2026.10.5','2026.10.9']:
            with tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();p,i,c,policy=inputs(root);source,rows,cache,_=quarantine_fixture(root/'trusted-state');out=root/'snapshot.sqlite';before=source.read_bytes();namespace=sorted(source.parent.iterdir());opts=self.options(q,root,source,policy);opts['release']=release
                receipt=q.capture(source,out,**opts)
                self.assertEqual(before,source.read_bytes());self.assertEqual(namespace,sorted(source.parent.iterdir()))
                self.assertEqual(receipt['transformation'],'none-preserve-quarantine-schema2');self.assertFalse(receipt['operational_ready'])
                verified=q.verify(out,receipt,budgets=policy['budgets'])
                with closing(sqlite3.connect(out.as_uri()+'?mode=ro',uri=True)) as db:
                    self.assertEqual(db.execute('SELECT * FROM quarantined_databases ORDER BY path COLLATE BINARY').fetchall(),sorted(rows))
                    self.assertEqual(db.execute('SELECT * FROM agent_integrity_verifications ORDER BY path COLLATE BINARY').fetchall(),sorted(cache))
                restore=root/'fresh.sqlite';q.restore_raw(out,restore,receipt,budgets=policy['budgets'])
                self.assertEqual(q.verify(restore,q.describe(restore,budgets=policy['budgets']),budgets=policy['budgets'])['readback'],verified['readback'])
                self.assertEqual(out.stat().st_mode&0o777,0o600)
    def test_unknown_schema_wal_existing_and_limits_refuse(self):
        q=self.api();import sqlite3
        for fault in ['extra-table','schema-version','index','wal','existing','rows','rowbytes','deadline','root','identity']:
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();p,i,c,policy=inputs(root);source,_,_,db=quarantine_fixture(root/'trusted-state',wal=fault=='wal');out=root/'snapshot.sqlite'
                if db:self.addCleanup(db.close)
                if fault in ('extra-table','schema-version','index'):
                    with closing(sqlite3.connect(source)) as conn:conn.execute({'extra-table':'CREATE TABLE evil(a)','schema-version':'PRAGMA user_version=3','index':'CREATE INDEX evil ON quarantined_databases(kind)'}[fault])
                if fault=='existing':out.write_text('keep')
                if fault=='rows':policy['budgets']['max_rows']=1
                if fault=='rowbytes':policy['budgets']['max_row_bytes']=1
                if fault=='deadline':policy['budgets']['deadline_seconds']=0
                opts=self.options(q,root,source,policy)
                if fault=='root':opts['trusted_source_root']=root/'other'
                if fault=='identity':opts['expected_source_identity']='f'*64
                with self.assertRaises(SafeError):q.capture(source,out,**opts)
                if fault=='existing':self.assertEqual(out.read_text(),'keep')
                else:self.assertFalse(out.exists())
    def test_tamper_and_fsync_fault_never_publish(self):
        q=self.api()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);source,_,_,_=quarantine_fixture(root/'trusted-state');out=root/'snapshot.sqlite';opts=self.options(q,root,source,policy)
            receipt=q.capture(source,out,**opts);out.write_bytes(out.read_bytes()+b'x')
            with self.assertRaises(SafeError):q.verify(out,receipt,budgets=policy['budgets'])
            with patch('trasporto.quarantine._directory_sync',side_effect=OSError('injected')):
                with self.assertRaises(SafeError):q.capture(source,root/'fault.sqlite',**opts)
            self.assertFalse((root/'fault.sqlite').exists())

class ReadinessData(unittest.TestCase):
    def test_raw_never_ready_and_projection_requires_fresh_target_identity(self):
        from trasporto import quarantine as q
        if not hasattr(q,'verify_projection_data'):self.fail('missing S04 API')
        from trasporto.integrity import digest,canonical
        import hashlib
        from capture_fixtures import H,NOW,LATER
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);binding=i['binding'];file={'path':'raw.sqlite','bytes':1,'sha256':H};projected=dict(file,path='projection.sqlite',sha256='b'*64);verifyfile=dict(file,path='verify.json');empty=hashlib.sha256(b'').hexdigest()
            projection={'schema':'trasporto-quarantine-projection-v1','binding':binding,'raw_generation_sha256':H,'raw_artifact':file,'projection_artifact':projected,'transform_id':'trasporto-quarantine-runtime-projection-v1','transform_code_sha256':H,'transform_policy_digest':H,'decision_schema_digest':H,'decision_rows_before_digest':H,'decision_rows_after_digest':H,'cache_rows_before':1,'cache_rows_after':0,'cache_before_digest':H,'cache_after_digest':empty,'independent_verification':verifyfile,'target_identity_digest':binding['target_identity_digest'],'formal_roots_digest':H,'physical_database_identity_digest':H,'unresolved_decisions_digest':empty,'unresolved_decision_count':0,'state':'runtime_projection','operational_ready':False,'activation_allowed':False,'writers_started':[]}
            keys=['binding','raw_artifact','projection_artifact','transform_id','transform_code_sha256','transform_policy_digest','decision_schema_digest','decision_rows_before_digest','decision_rows_after_digest','cache_rows_after','target_identity_digest','formal_roots_digest','physical_database_identity_digest']
            verification={k:projection[k] for k in keys};verification.update(schema='trasporto-quarantine-projection-content-verification-v1',observed={'start':NOW,'end':NOW},checks={k:True for k in ['integrity_ok','foreign_keys_empty','schema_ok','owner_binding_ok','content_readback_ok']})
            projection['independent_verification']={'path':'verify.json','bytes':len(canonical(verification))+1,'sha256':hashlib.sha256(canonical(verification)+b'\n').hexdigest()}
            q.verify_projection_data(projection,verification=verification,raw_generation_sha256=H,raw_artifact=file,expected_transform_code_sha256=H,expected_transform_policy_digest=H)
            kwargs={'trusted_projection_sha256':hashlib.sha256(canonical(projection)+b'\n').hexdigest(),'trusted_target_proof_sha256':H,'expected_target_identity_digest':binding['target_identity_digest'],'expected_formal_roots_digest':H,'expected_physical_database_identity_digest':H,'expected_producer_id':'independent-target','binding':binding,'policy':policy}
            for proof in (None,{'state':'raw_audit_only'}):
                with self.assertRaises(SafeError):q.evaluate_target_readiness_data(projection,proof=proof,**kwargs)
            proof={'schema':'trasporto-quarantine-target-proof-v1','binding':binding,'projection_receipt_sha256':kwargs['trusted_projection_sha256'],'projection_artifact_sha256':projected['sha256'],'target_identity_digest':binding['target_identity_digest'],'formal_roots_digest':H,'physical_database_identity_digest':H,'checked':{'start':NOW,'end':NOW},'expires_at':LATER,'checks':verification['checks'],'cache_nonreuse_verified':True,'unresolved_decision_count':0,'producer_id':'independent-target','raw_observation_sha256':H}
            kwargs['trusted_target_proof_sha256']=hashlib.sha256(canonical(proof)+b'\n').hexdigest();result=q.evaluate_target_readiness_data(projection,proof=proof,**kwargs);self.assertTrue(result['target_proof_join_valid']);self.assertFalse(result['activation_allowed'])
            for field in ('target_identity_digest','formal_roots_digest','physical_database_identity_digest'):
                bad=copy.deepcopy(proof);bad[field]='c'*64;kw=dict(kwargs,trusted_target_proof_sha256=hashlib.sha256(canonical(bad)+b'\n').hexdigest())
                with self.assertRaises(SafeError):q.evaluate_target_readiness_data(projection,proof=bad,**kw)
            bad=copy.deepcopy(projection);bad['decision_rows_after_digest']='f'*64
            with self.assertRaises(SafeError):q.verify_projection_data(bad,verification=verification,raw_generation_sha256=H,raw_artifact=file,expected_transform_code_sha256=H,expected_transform_policy_digest=H)

class ReceiptStrictness(unittest.TestCase):
    def test_raw_receipt_cannot_claim_ready_or_future_hash(self):
        from trasporto import quarantine as q
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);source,_,_,_=quarantine_fixture(root/'trusted-state')
            from trasporto.inventory import physical_identity
            receipt=q.capture(source,root/'raw.sqlite',trusted_source_root=source.parent,expected_root_identity=physical_identity(source.parent),expected_source_identity=physical_identity(source),release='2026.10.5',budgets=policy['budgets'],namespace_guard=lambda *args:None)
            for change in ({'operational_ready':True},{'generation_sha256':'a'*64},{'source_transaction_digest':'f'*64}):
                with self.subTest(change=change),self.assertRaises(SafeError):q.verify(root/'raw.sqlite',dict(receipt,**change),budgets=policy['budgets'])

class WorkerIsolation(unittest.TestCase):
    def test_hostile_pythonpath_startup_hook_not_inherited(self):
        from trasporto import quarantine as q
        from trasporto.inventory import physical_identity
        import os
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);source,_,_,_=quarantine_fixture(root/'trusted-state');hostile=root/'hostile';hostile.mkdir();marker=root/'ambient-hook-ran'
            (hostile/'sitecustomize.py').write_text('from pathlib import Path\nPath('+repr(str(marker))+').write_text("ambient hook")\n')
            with patch.dict(os.environ,{'PYTHONPATH':str(hostile),'NODE_OPTIONS':'generated-private-env'}):q.capture(source,root/'raw.sqlite',trusted_source_root=source.parent,expected_root_identity=physical_identity(source.parent),expected_source_identity=physical_identity(source),release='2026.10.5',budgets=policy['budgets'],namespace_guard=lambda *args:None)
            self.assertFalse(marker.exists())

class NamespacePreflight(unittest.TestCase):
    def test_wrong_root_refuses_before_source_header_open(self):
        from trasporto import quarantine as q
        from trasporto.inventory import physical_identity
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);source,_,_,_=quarantine_fixture(root/'trusted-state')
            with patch.object(q,'_source',side_effect=AssertionError('untrusted source header opened')):
                with self.assertRaises(SafeError):q.capture(source,root/'out',trusted_source_root=root/'wrong',expected_root_identity='a'*64,expected_source_identity=physical_identity(source),release='2026.10.5',budgets=policy['budgets'],namespace_guard=lambda *args:None)

class LockAndCorruptionBoundaries(unittest.TestCase):
    def test_exclusive_source_lock_is_bounded_and_leaves_no_published_artifact(self):
        from trasporto import quarantine as q
        from trasporto.inventory import physical_identity
        from contextlib import closing
        import sqlite3,time
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);source,_,_,_=quarantine_fixture(root/'trusted-state');before=source.read_bytes();b=policy['budgets'];b.update(deadline_seconds=1,busy_timeout_ms=100000)
            with closing(sqlite3.connect(source)) as lock:
                lock.execute('BEGIN EXCLUSIVE');started=time.monotonic()
                with self.assertRaises(SafeError):q.capture(source,root/'out.sqlite',trusted_source_root=source.parent,expected_root_identity=physical_identity(source.parent),expected_source_identity=physical_identity(source),release='2026.10.5',budgets=b,namespace_guard=lambda *args:None)
                self.assertLess(time.monotonic()-started,3);lock.rollback()
            self.assertEqual(before,source.read_bytes());self.assertFalse((root/'out.sqlite').exists())
    def test_corrupt_source_and_page_work_limits_never_publish(self):
        from trasporto import quarantine as q
        from trasporto.inventory import physical_identity
        for fault in ('corrupt','pages','steps'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();p,i,c,policy=inputs(root);source,_,_,_=quarantine_fixture(root/'trusted-state')
                if fault=='corrupt':
                    data=bytearray(source.read_bytes());data[4096:4128]=b'\xff'*32;source.write_bytes(data)
                if fault=='pages':policy['budgets']['max_database_pages']=1
                if fault=='steps':policy['budgets'].update(pages_per_step=1,max_steps=1,max_page_work=1)
                before=source.read_bytes()
                with self.assertRaises(SafeError):q.capture(source,root/'out.sqlite',trusted_source_root=source.parent,expected_root_identity=physical_identity(source.parent),expected_source_identity=physical_identity(source),release='2026.10.5',budgets=policy['budgets'],namespace_guard=lambda *args:None)
                self.assertEqual(before,source.read_bytes());self.assertFalse((root/'out.sqlite').exists())

class CleanupBoundary(unittest.TestCase):
    def test_cleanup_permission_failure_is_unknown_not_success_or_rollback(self):
        from trasporto import quarantine as q
        from trasporto.inventory import physical_identity
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);source,_,_,_=quarantine_fixture(root/'trusted-state');before=source.read_bytes();original=Path.unlink
            def denied(path,*args,**kwargs):
                if path.name=='worker.json' and path.parent.name.startswith('.trasporto-quarantine-'):raise PermissionError('owned cleanup fault')
                return original(path,*args,**kwargs)
            with patch.object(Path,'unlink',denied):
                with self.assertRaisesRegex(SafeError,'cleanup-unknown'):q.capture(source,root/'out.sqlite',trusted_source_root=source.parent,expected_root_identity=physical_identity(source.parent),expected_source_identity=physical_identity(source),release='2026.10.5',budgets=policy['budgets'],namespace_guard=lambda *args:None)
            self.assertEqual(before,source.read_bytes());self.assertTrue((root/'out.sqlite').exists())
