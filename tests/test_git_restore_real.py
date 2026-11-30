"""Explicit local generated Git safety probes; never developer repositories."""
import copy,hashlib,os,subprocess,tempfile,time,unittest
from pathlib import Path
from trasporto.integrity import SafeError
from capture_fixtures import inputs,execution
from restore_fixtures import create_repositories
from trasporto.git_restore import GitBackend,tool_metadata
REQUIRED=('TRASPORTO_TEST_GIT','TRASPORTO_TEST_RESTORE_ROOT')
@unittest.skipUnless(all(os.environ.get(k) for k in REQUIRED),'requires explicit pinned Git and generated private parent')
class RealGit(unittest.TestCase):
    def make(self):
        root=Path(tempfile.mkdtemp(prefix='trasporto-git-safety-',dir=Path(os.environ['TRASPORTO_TEST_RESTORE_ROOT']).resolve())).resolve();workspace=root/'workspace';workspace.mkdir(mode=0o700);create_repositories(root,workspace);p,i,c,policy=inputs(root);ctx,store=execution(root,i,policy);tool=Path(os.environ['TRASPORTO_TEST_GIT']).resolve();env={'HOME':str(root/'git-home'),'TMPDIR':str(root/'git-tmp'),'PATH':os.defpath};backend=GitBackend(tool,tool_sha256=tool_metadata(tool)['sha256'],environment=env,timeout=10,max_stdout_bytes=10**6,execution_context=ctx,scratch_parent=root,budgets=policy['budgets']);return root,workspace/'repo',backend
    def test_source_readonly_index_config_refs_worktree(self):
        root,repo,backend=self.make()
        def snapshot():return {str(p.relative_to(repo)):(p.stat().st_ino,p.stat().st_mode,hashlib.sha256(p.read_bytes()).hexdigest()) for p in repo.rglob('*') if p.is_file()}
        before=snapshot();backend._preflight(repo);backend._state(repo);self.assertEqual(before,snapshot())
    def test_hostile_config_includes_filters_fsmonitor_hooks_never_execute(self):
        for key,value in [('core.fsmonitor','!touch'),('filter.evil.process','touch'),('alias.status','!touch'),('core.hooksPath','/unknown'),('include.path','fifo')]:
            with self.subTest(key=key):
                root,repo,backend=self.make();marker=root/'must-not-exist';fifo=root/'outside-unreadable-fifo';os.mkfifo(fifo,0o600);config=repo/'.git/config';section,field=key.rsplit('.',1)
                if section.startswith('filter.') or section.startswith('alias.'):
                    parts=section.split('.',1);section=parts[0]+' "'+parts[1]+'"'
                actual=str(fifo) if key=='include.path' else value+' '+str(marker)
                with config.open('a') as out:out.write('\n['+section+']\n\t'+field+' = '+actual+'\n')
                start=time.monotonic()
                with self.assertRaises(SafeError):backend._preflight(repo)
                self.assertLess(time.monotonic()-start,5);self.assertFalse(marker.exists())
    def test_unsupported_storage_index_and_attributes_refuse(self):
        for kind in ('shallow','alternates','attributes','lfs','assume','skip','intent'):
            with self.subTest(kind=kind):
                root,repo,backend=self.make();git=str(backend.executable)
                if kind=='shallow':(repo/'.git/shallow').write_text('a'*40+'\n')
                elif kind=='alternates':(repo/'.git/objects/info/alternates').write_text('/outside/no-read\n')
                elif kind=='attributes':(repo/'.gitattributes').write_text('* filter=evil\n')
                elif kind=='lfs':(repo/'lfs').write_text('version https://git-lfs.github.com/spec/v1\noid sha256:'+'a'*64+'\nsize 1\n')
                else:
                    name='intent-new' if kind=='intent' else 'mode.txt'
                    if kind=='intent':(repo/name).write_text('intent\n');args=['add','-N',name]
                    else:args=['update-index','--'+('assume-unchanged' if kind=='assume' else 'skip-worktree'),name]
                    subprocess.run([git,*args],cwd=repo,env=backend.environment,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
                with self.assertRaises(SafeError):backend._preflight(repo)
