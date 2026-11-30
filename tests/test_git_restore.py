import hashlib,os,subprocess,tempfile,unittest
from pathlib import Path
from trasporto.integrity import SafeError,digest
import trasporto.git_restore as module

class GitContracts(unittest.TestCase):
    def test_fixed_backend_contract_exists(self):
        self.assertTrue(callable(getattr(module,'GitBackend',None)),'missing fixed source/restore Git backend')
    def test_unsafe_patch_paths_refuse(self):
        validator=getattr(module,'validate_patch_paths',None)
        self.assertTrue(callable(validator),'missing patch path preflight')
        for path in (b'../outside',b'/absolute',b'.git/config',b'foo.sqlite',b'x-wal'):
            with self.subTest(path=path):
                with self.assertRaises(SafeError):validator(b'diff --git a/'+path+b' b/'+path+b'\n--- a/'+path+b'\n+++ b/'+path+b'\n')
        validator(b'diff --git a/space name b/space name\nindex '+b'a'*40+b'..'+b'b'*40+b' 100644\n--- a/space name\n+++ b/space name\n@@ -1 +1 @@\n-a\n+b\n')

    def test_base_and_index_records_preflight_all_paths(self):
        check=getattr(module,'validate_index_records',None);self.assertTrue(callable(check),'missing exact NUL-index preflight')
        for mode,path in [(b'100644',b'../escape'),(b'120000',b'link'),(b'160000',b'submodule'),(b'100644',b'.git/config'),(b'100644',b'x.sqlite')]:
            with self.subTest(mode=mode,path=path),self.assertRaises(SafeError):check(mode+b' '+b'a'*40+b' 0\t'+path+b'\x00')
        check(b'100644 '+b'a'*40+b' 0\tspace name\x00')

    def test_fixed_worker_stdout_replacement_retains_foreign_inode(self):
        import sys
        from capture_fixtures import inputs,execution
        from trasporto.git_restore import GitBackend,tool_metadata
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p,i,c,policy=inputs(root);ctx,store=execution(root,i,policy);tool=root/'git-double';tool.write_text('#!'+sys.executable+'\nimport pathlib,sys\nroot=pathlib.Path(__file__).parent\nfor stage in root.glob(".trasporto-git-command-*"):\n p=stage/"stdout"\n if p.exists():p.unlink();p.write_bytes(b"foreign retained")\nprint("original stdout")\n');tool.chmod(0o700);backend=GitBackend(tool,tool_sha256=tool_metadata(tool)['sha256'],environment={'HOME':str(root),'TMPDIR':str(root),'PATH':os.defpath},timeout=5,max_stdout_bytes=10000,execution_context=ctx,scratch_parent=root,budgets=policy['budgets'])
            with self.assertRaises(SafeError):backend._command(['--version'],cwd=root)
            stages=list(root.glob('.trasporto-git-command-*'));self.assertEqual(len(stages),1);self.assertEqual((stages[0]/'stdout').read_bytes(),b'foreign retained')

    def test_process_group_denial_is_bounded_unready_and_reaps_direct_child(self):
        import sys,time,signal
        from unittest.mock import patch
        from capture_fixtures import inputs
        from trasporto import capture_backends,transport
        original_popen=subprocess.Popen;original_killpg=os.killpg
        for kind in ('native','age'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();p,i,c,policy=inputs(root);script=root/'child.py';script.write_text('import sys,time\nsys.stdout.write("x"*1000);sys.stdout.flush();time.sleep(10)\n');children=[]
                def spawn(*a,**kw):
                    child=original_popen(*a,**kw);children.append(child);return child
                started=time.monotonic()
                try:
                    with patch.object(subprocess,'Popen',side_effect=spawn),patch.object(os,'killpg',side_effect=PermissionError('denied')),patch.object(capture_backends,'inspect_process_budget',return_value=0):
                        with self.assertRaisesRegex(SafeError,'cleanup-unknown'):
                            if kind=='native':
                                b=policy['budgets'];b['max_command_bytes']=100;capture_backends.run_bounded([sys.executable,str(script)],root/'out',environment={'PATH':os.defpath},cwd=root,budgets=b,scratch_root=root)
                            else:transport._run([sys.executable,str(script)],root/'out',timeout=2,max_bytes=100,env={'PATH':os.defpath},cwd=root)
                    self.assertLess(time.monotonic()-started,3)
                    self.assertEqual(len(children),1);self.assertIsNotNone(children[0].returncode);self.assertTrue(children[0].stdout.closed)
                finally:
                    for child in children:
                        if child.poll() is None:
                            original_killpg(child.pid,signal.SIGKILL);child.wait(timeout=2)
                        if child.stdout is not None:child.stdout.close()
