"""Actual cross-process lock controls for schema2 live-source inspection."""
from contextlib import closing
import fcntl
import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from capture_fixtures import inputs, quarantine_fixture, execution
from trasporto.integrity import SafeError, digest
from trasporto.inventory import inventory

SQL_READER = """import sqlite3,sys
try:
 c=sqlite3.connect(sys.argv[1]+'?mode=ro&cache=private',uri=True,timeout=0.05)
 try:c.execute('SELECT count(*) FROM quarantined_databases').fetchone()
 finally:c.close()
except sqlite3.OperationalError:sys.exit(11)
"""
LOCK_READER = """import fcntl,os,sys
f=os.open(sys.argv[1],os.O_RDWR)
try:
 try:fcntl.lockf(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
 except BlockingIOError:sys.exit(11)
finally:os.close(f)
"""
SQL_WRITER = """import sqlite3,sys
try:
 c=sqlite3.connect(sys.argv[1],timeout=0.05)
 try:c.execute('BEGIN IMMEDIATE');c.rollback()
 finally:c.close()
except sqlite3.OperationalError:sys.exit(11)
"""

class SourceInspectionLocks(unittest.TestCase):
    def probe(self, path, *, sqlite=True):
        p=subprocess.run([sys.executable,'-I','-B','-c',SQL_READER if sqlite else LOCK_READER,str(path.as_uri() if sqlite else path)],capture_output=True,timeout=3)
        self.assertIn(p.returncode,(0,11),p.stderr)
        return p.returncode
    def fixture(self, root, *, native=True):
        p,i,caps,policy=inputs(root);source,*_=quarantine_fixture(root/'source-state')
        p['resources'].append({'id':'database','key':{'root_id':'state','path':source.name},'disposition':'native-db' if native else 'non-db-base','required':True,'database_type':'global' if native else None,'agent_id':None,'provider_id':'official-openclaw-v1' if native else None})
        return p,i,caps,policy,source
    def test_native_inventory_preserves_existing_sqlite_exclusive_lock(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy,source=self.fixture(root)
            with closing(sqlite3.connect(source)) as held:
                held.execute('BEGIN EXCLUSIVE');self.assertEqual(self.probe(source),11)
                result=inventory(p,binding=i['binding'],policy=policy)
                self.assertEqual(len(result['databases']),1);self.assertTrue(held.in_transaction)
                self.assertEqual(self.probe(source),11,'inventory released the live SQLite lock')
                self.assertFalse(Path(policy['output_root']).exists());held.rollback()
            self.assertEqual(self.probe(source),0)
    def test_unknown_sqlite_denial_preserves_existing_exclusive_lock(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy,source=self.fixture(root,native=False)
            with closing(sqlite3.connect(source)) as held:
                held.execute('BEGIN EXCLUSIVE');self.assertEqual(self.probe(source),11)
                with self.assertRaisesRegex(SafeError,'^unknown-database$'):inventory(p,binding=i['binding'],policy=policy)
                self.assertTrue(held.in_transaction);self.assertEqual(self.probe(source),11,'refusal released the live SQLite lock')
                self.assertFalse(Path(policy['output_root']).exists());held.rollback()
            self.assertEqual(self.probe(source),0)
    def test_native_header_mismatch_denial_preserves_posix_lock(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root);source=root/'source-state'/'note.txt'
            p['resources'][0].update(disposition='native-db',database_type='global',provider_id='official-openclaw-v1')
            with source.open('r+b') as held:
                fcntl.lockf(held,fcntl.LOCK_EX|fcntl.LOCK_NB);self.assertEqual(self.probe(source,sqlite=False),11)
                with self.assertRaisesRegex(SafeError,'^unknown-database$'):inventory(p,binding=i['binding'],policy=policy)
                self.assertEqual(self.probe(source,sqlite=False),11,'native mismatch denial released a held POSIX lock')
                self.assertFalse(Path(policy['output_root']).exists())
            self.assertEqual(self.probe(source,sqlite=False),0)
    def test_non_db_and_explicit_sidecar_hashing_preserve_posix_locks(self):
        for name in ('note.txt','openclaw.sqlite-shm'):
            with self.subTest(name=name),tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();p,i,cs,policy=inputs(root);source=root/'source-state'/name
                if name!='note.txt':
                    source.write_bytes(b'generated sidecar bytes, not a live SQLite mapping')
                    p['resources'].append(dict(p['resources'][0],id='sidecar',key={'root_id':'state','path':name},disposition='discard',required=False))
                with source.open('r+b') as held:
                    fcntl.lockf(held,fcntl.LOCK_EX|fcntl.LOCK_NB);self.assertEqual(self.probe(source,sqlite=False),11)
                    result=inventory(p,binding=i['binding'],policy=policy);self.assertTrue(any(e['key']['path']==name for e in result['entries']))
                    self.assertEqual(self.probe(source,sqlite=False),11,'nonDB content inspection released the existing POSIX lock')
                self.assertEqual(self.probe(source,sqlite=False),0)
    def test_wal_writer_lock_survives_native_and_explicit_sidecar_inspection(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy,source=self.fixture(root)
            with closing(sqlite3.connect(source)) as held:
                self.assertEqual(held.execute('PRAGMA journal_mode=WAL').fetchone()[0],'wal')
                held.execute('BEGIN IMMEDIATE')
                def writer_probe():
                    result=subprocess.run([sys.executable,'-I','-B','-c',SQL_WRITER,str(source)],capture_output=True,timeout=3)
                    self.assertIn(result.returncode,(0,11),result.stderr);return result.returncode
                self.assertEqual(writer_probe(),11)
                for suffix in ('-wal','-shm'):
                    side=Path(str(source)+suffix);self.assertTrue(side.exists())
                    p['resources'].append(dict(p['resources'][0],id='side'+suffix,key={'root_id':'state','path':side.name},disposition='discard',required=False))
                self.assertEqual(len(inventory(p,binding=i['binding'],policy=policy)['databases']),1)
                self.assertTrue(held.in_transaction);self.assertEqual(writer_probe(),11,'inspection released SQLite WAL writer lock')
                held.rollback();self.assertEqual(writer_probe(),0)
    def test_whole_capture_rescan_preserves_locks_and_refuses_without_output(self):
        from trasporto.capture import plan_capture,capture_layers
        from trasporto.capture_backends import OfficialCaptureBackend
        for unknown in (False,True):
            with self.subTest(unknown=unknown),tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();p,i,cs,policy,source=self.fixture(root,native=not unknown)
                if unknown:
                    # Admit a genuine nonDB plan, then replace its leaf with SQLite.
                    source.unlink();source=source.with_name('generated.txt');p['resources'][-1]['key']['path']=source.name;source.write_text('generated before source drift')
                ctx,store=execution(root,i,policy);i=inventory(p,binding=i['binding'],policy=policy)
                plan=plan_capture(p,i,capabilities=cs,policy=policy);self.assertEqual(plan['blockers'],[])
                if unknown:
                    source.unlink()
                    with closing(sqlite3.connect(source)) as db:db.execute('CREATE TABLE quarantined_databases(a)');db.commit()
                launcher=root/'fixed-unit-launcher';launcher.write_bytes(b'never executed')
                backend=OfficialCaptureBackend(runtime=Path(sys.executable).resolve(),launcher=launcher,runtime_sha256=hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),launcher_sha256=hashlib.sha256(launcher.read_bytes()).hexdigest(),release='2026.10.5',profile_name='generated',source_state=source.parent,config_path=source.parent/'openclaw.json')
                head=store.read_current()['head']
                with closing(sqlite3.connect(source)) as held,patch.object(backend,'capture_database',side_effect=AssertionError('backend executed after rescan refusal')) as capture:
                    held.execute('BEGIN EXCLUSIVE');self.assertEqual(self.probe(source),11)
                    # Native success reaches the later independently selected capability
                    # mismatch. Unknown DB fails during the mandatory source rescan.
                    with self.assertRaisesRegex(SafeError,'^unknown-database$' if unknown else '^capability-unaccepted$'):
                        capture_layers(plan,trusted_plan_digest=digest(plan),backends={'official-openclaw-v1':backend,'execution_context':ctx})
                    self.assertTrue(held.in_transaction);self.assertEqual(self.probe(source),11,'capture rescan released the live source lock');capture.assert_not_called()
                    self.assertFalse(Path(policy['output_root']).exists());self.assertFalse(Path(policy['audit_root']).exists());self.assertEqual(store.read_current()['head'],head);held.rollback()
                self.assertEqual(self.probe(source),0)
    def test_inventory_content_worker_does_not_run_ambient_python_startup(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,cs,policy=inputs(root);evil=root/'ambient';evil.mkdir();marker=root/'startup-ran'
            (evil/'sitecustomize.py').write_text('from pathlib import Path;Path('+repr(str(marker))+').write_text("ran")')
            with patch.dict(os.environ,{'PYTHONPATH':str(evil),'PYTHONSTARTUP':str(evil/'sitecustomize.py'),'NODE_OPTIONS':'--not-a-real-option'}):
                self.assertEqual(len(inventory(p,binding=i['binding'],policy=policy)['entries']),1)
            self.assertFalse(marker.exists())
