"""Test-runner setup must not change production namespace admission."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

class RunnerEnvironment(unittest.TestCase):
    def runner(self):
        path=Path(__file__).with_name('run_offline.py')
        self.assertTrue(path.is_file(), 'missing canonical offline runner')
        spec=importlib.util.spec_from_file_location('offline_runner',path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        return module

    def test_temporary_alias_is_normalized_before_fixture_creation(self):
        module=self.runner()
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw).resolve();actual=root/'physical';actual.mkdir();alias=root/'alias';alias.symlink_to(actual,target_is_directory=True)
            previous=tempfile.tempdir
            try:
                module.configure_tempdir(alias)
                with tempfile.TemporaryDirectory() as generated:self.assertEqual(Path(generated).parent,actual)
            finally:tempfile.tempdir=previous

    def test_missing_retention_is_an_explicit_environment_error(self):
        module=self.runner()
        with patch.object(os,'waitid',None):
            with self.assertRaisesRegex(RuntimeError,'waitid.*Python 3.13'):module.require_child_retention()

    def test_fixture_setup_does_not_weaken_production_symlink_refusal(self):
        module=self.runner()
        from trasporto.integrity import SafeError,safe_path
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw).resolve();actual=root/'physical';actual.mkdir();alias=root/'alias';alias.symlink_to(actual,target_is_directory=True)
            previous=tempfile.tempdir
            try:
                module.configure_tempdir(alias)
                with self.assertRaises(SafeError):safe_path(alias/'untrusted')
            finally:tempfile.tempdir=previous

    def test_pipe_identity_includes_access_direction_even_with_same_stat(self):
        import time
        from trasporto.s06_validation import _PipeLedger
        from trasporto.integrity import SafeError
        ledger=_PipeLedger();ledger.deadline=time.monotonic()+5
        read,write=os.pipe()
        try:
            os.set_blocking(read,False);os.set_blocking(write,False)
            same=os.fstat(read)
            with patch.object(os,'fstat',return_value=same):
                self.assertNotEqual(ledger._descriptor(read),ledger._descriptor(write))
                ledger.identities={read:ledger._descriptor(read)}
                os.dup2(write,read,inheritable=False)
                with self.assertRaisesRegex(SafeError,'backend-cleanup-unknown'):ledger._check_fd(read)
        finally:os.close(read);os.close(write)
