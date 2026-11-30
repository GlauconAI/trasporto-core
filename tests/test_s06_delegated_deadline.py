"""Finite adjacent readback/validation edges consume the caller's deadline."""
import copy
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from trasporto import quarantine, capture_backends, capture, layers, materialize
from trasporto.integrity import SafeError,digest
from capture_fixtures import inputs, quarantine_fixture
from s06_fixtures import materialization_fixture, materialization_controls, materialization_backend


class DelegatedDeadline(unittest.TestCase):
    def scalar_expiry(self, call):
        real=capture._shape;seen=[];started=time.monotonic()
        def shape(*args,**kwargs):
            seen.append(time.monotonic()-started);result=real(*args,**kwargs)
            if len(seen)==1:time.sleep(.22)
            return result
        with patch.object(capture,'_shape',side_effect=shape),self.assertRaises(SafeError):call(started+.15)
        self.assertGreaterEqual(time.monotonic()-started,.22,'real delayed validation was not reached')
        self.assertEqual(len(seen),1,'later recursive validation after expiry')

    def test_capture_schema_uses_complete_original_schema_but_stops_after_expiry(self):
        with tempfile.TemporaryDirectory() as t:
            _,_,_,p=inputs(Path(t))
            self.scalar_expiry(lambda d:layers.validate('Policy',p,_capture=True,_deadline=d))

    def test_quarantine_readback_stops_in_validation_before_source_or_child(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);_,_,_,p=inputs(root);raw,*_=quarantine_fixture(root/'raw')
            with patch.object(quarantine,'_source',side_effect=AssertionError('late source open')),patch.object(quarantine,'_run_worker',side_effect=AssertionError('late child')):
                self.scalar_expiry(lambda d:quarantine.describe(raw,budgets=p['budgets'],deadline=d))

    def test_official_readback_stops_before_source_or_child(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);_,_,_,p=inputs(root)
            db={'database_id':'global','key':{'root_id':'state','path':'openclaw.sqlite'},'database_type':'global','agent_id':None,'provider_id':'official-openclaw-v1','schema_contract_digest':'a'*64,'required':True}
            with patch.object(quarantine,'_source',side_effect=AssertionError('late source open')),patch.object(capture_backends,'run_bounded',side_effect=AssertionError('late child')):
                self.scalar_expiry(lambda d:capture_backends.readback_database(root/'missing',db,budgets=p['budgets'],scratch_root=root,deadline=d))

    def test_projection_join_stops_before_later_validation_or_hash(self):
        # Reuse the valid closed DATA example; this is a schema/codec unit test,
        # not a native-interop or independently authenticated target proof.
        from test_quarantine import ReadinessData
        seen=[];real=quarantine.verify_projection_data
        def observe(*a,**kw):
            if not seen:seen.append((copy.deepcopy(a),copy.deepcopy(kw)))
            return real(*a,**kw)
        with patch.object(quarantine,'verify_projection_data',side_effect=observe):
            ReadinessData('test_raw_never_ready_and_projection_requires_fresh_target_identity').test_raw_never_ready_and_projection_requires_fresh_target_identity()
        args,kw=seen[0]
        self.scalar_expiry(lambda d:real(*args,**kw,_deadline=d))

    def test_journal_selected_cap_clamped_before_whole_plan_validation(self):
        root=Path(tempfile.mkdtemp(prefix='s6-journal-clock-'));root.chmod(0o700)
        f=materialization_fixture(root);c=materialization_controls(f);b=materialization_backend(f,c)
        b.budgets=copy.deepcopy(f.materialization_policy['budgets']);b.budgets.update(total_seconds=1,command_seconds=1)
        real=capture._shape;seen=[]
        def shape(*a,**kw):
            seen.append(True);r=real(*a,**kw)
            if len(seen)==1:time.sleep(1.1)
            return r
        with patch.object(capture,'_shape',side_effect=shape),self.assertRaisesRegex(SafeError,'budget-exceeded'):
            materialize.inspect_fixture_journal(c.plan,trusted_plan_digest=digest(c.plan),trusted_journal_head_digest=None,backend=b)
        self.assertEqual(len(seen),1);self.assertFalse(b.journal_root.exists())

    def test_directory_sync_expiring_real_lstat_starts_no_fsync(self):
        root=Path(tempfile.mkdtemp(prefix='s6-sync-clock-'));root.chmod(0o700)
        real=Path.lstat;seen=[];deadline=time.monotonic()+.15
        def stat(path,*a,**kw):
            result=real(path,*a,**kw);seen.append(path)
            if len(seen)==1:time.sleep(.22)
            return result
        with patch.object(Path,'lstat',stat),patch.object(os,'fsync',side_effect=AssertionError('late fsync')),self.assertRaises(SafeError):quarantine._directory_sync(root,deadline=deadline)
        self.assertEqual(len(seen),1)

    def test_owned_workspace_expiring_parent_identity_does_not_mkdir(self):
        from trasporto.transport import OwnedTree
        root=Path(tempfile.mkdtemp(prefix='s6-owned-clock-'));root.chmod(0o700)
        real=OwnedTree.identity;seen=[];deadline=time.monotonic()+.15
        def identity(p):
            result=real(p);seen.append(p);time.sleep(.22);return result
        with patch.object(OwnedTree,'identity',side_effect=identity),patch.object(tempfile,'mkdtemp',side_effect=AssertionError('late mkdir')),self.assertRaises(SafeError):OwnedTree(root,deadline=deadline)
        self.assertEqual(seen,[root])

    def test_owned_directory_expiring_exists_does_not_create_next_directory(self):
        from trasporto.transport import OwnedTree
        root=Path(tempfile.mkdtemp(prefix='s6-mkdir-clock-'));root.chmod(0o700);tree=OwnedTree(root)
        real=Path.exists;seen=[];deadline=time.monotonic()+.15
        def exists(path):
            result=real(path);seen.append(path);time.sleep(.22);return result
        with patch.object(Path,'exists',exists),self.assertRaises(SafeError):tree.mkdir('next',deadline=deadline)
        self.assertEqual(seen,[tree.root/'next']);self.assertFalse((tree.root/'next').exists())

    def test_empty_eof_expiry_starts_no_second_file_stat(self):
        from trasporto.transport import _metadata
        root=Path(tempfile.mkdtemp(prefix='s6-eof-clock-'));root.chmod(0o700);source=root/'empty';source.write_bytes(b'')
        opened=os.fdopen;stated=os.fstat;stats=[];reads=[];deadline=time.monotonic()+.15
        class Stream:
            def __init__(self,s):self.s=s
            def __getattr__(self,n):return getattr(self.s,n)
            def __enter__(self):self.s.__enter__();return self
            def __exit__(self,*a):return self.s.__exit__(*a)
            def read(self,*a):
                result=self.s.read(*a);reads.append(result);time.sleep(.22);return result
        def fstat(fd):stats.append(fd);return stated(fd)
        with patch.object(os,'fdopen',side_effect=lambda *a,**kw:Stream(opened(*a,**kw))),patch.object(os,'fstat',side_effect=fstat),self.assertRaises(SafeError):_metadata(source,1,deadline=deadline)
        self.assertEqual(reads,[b'']);self.assertEqual(len(stats),1)
