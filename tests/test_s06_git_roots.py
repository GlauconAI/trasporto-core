"""Real Git topology at separately selected final physical roots, no CLI dispatch."""
import hashlib,inspect,os,shutil,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from trasporto import git_restore as g
from trasporto.integrity import SafeError
from capture_fixtures import inputs,execution
from restore_fixtures import create_repositories
class GitPhysicalRoots(unittest.TestCase):
 def test_selected_root_paths_not_common_parent_guess(self):
  self.assertIn('root_paths',inspect.signature(g.verify_git_publication).parameters,'actual independently selected root mapping not implemented')
  with tempfile.TemporaryDirectory() as t:
   root=Path(t);p,i,c,cp=inputs(root);ctx,store=execution(root,i,cp);workspace=root/'source';workspace.mkdir()
   with patch.dict(os.environ,{'TRASPORTO_TEST_GIT':'/usr/bin/git'}):create_repositories(root,workspace)
   stage=root/'stage';stage.mkdir();a=stage/'one';a.mkdir();other=root/'different-stage-parent';other.mkdir();b=other/'two';b.mkdir();shutil.copytree(workspace/'repo',a/'repo');shutil.copytree(workspace/'linked',b/'linked');main=a/'repo';linked=b/'linked';admin=main/'.git/worktrees/linked';(linked/'.git').write_text('gitdir: '+os.path.relpath(admin,linked)+'\n');(admin/'gitdir').write_text(str(linked/'.git')+'\n')
   backend=g.GitBackend(Path('/usr/bin/git'),tool_sha256=g.tool_metadata(Path('/usr/bin/git'))['sha256'],environment={'HOME':str(root/'git-home'),'TMPDIR':str(root/'git-tmp'),'PATH':os.defpath},timeout=10,max_stdout_bytes=10**6,execution_context=ctx,scratch_parent=root,budgets=cp['budgets']);spec={'refs':backend._refs(main),'worktrees':[]}
   for rid,path,name in [('one',main,'repo'),('two',linked,'linked')]:
    head,branch,state=backend._state(path);spec['worktrees'].append({'location':{'root_id':rid,'path':name},'head':head,'branch':branch,**{k:{'sha256':hashlib.sha256(v).hexdigest()} for k,v in state.items()}})
   finalparent=root/'final';finalparent.mkdir();deeper=root/'deep';deeper.mkdir();(deeper/'nested').mkdir();finals={'one':finalparent/'nonlogical-main','two':deeper/'nested/nonlogical-linked'};stages={'one':a,'two':b};copies=root/'copies';copies.mkdir();copied={'one':copies/'a','two':copies/'b'};shutil.copytree(a,copied['one']);shutil.copytree(b,copied['two']);kwargs={'root_paths':copied,'destination_root_paths':finals}
   if 'source_root_paths' in inspect.signature(g.prepare_git_publication).parameters:kwargs['source_root_paths']=stages
   try:g.prepare_git_publication([spec],staging=copies,destination=finalparent,backend=backend,**kwargs)
   except SafeError as exc:self.fail('owned exact copies cannot rebind selected old administrative pointers: '+str(exc))
   a=copied['one'];b=copied['two'];a.rename(finals['one']);b.rename(finals['two']);(root/'git-home').mkdir(mode=0o700,exist_ok=True);(root/'git-home/.gitconfig').write_text('[diff]\n autoRefreshIndex = true\n');config=finals['one']/'repo/.git/config';config.write_text(config.read_text()+'\n[diff]\n autoRefreshIndex = true\n');indexes=[finals['one']/'repo/.git/index',finals['one']/'repo/.git/worktrees/linked/index'];before_indexes=[p.read_bytes() for p in indexes];self.assertTrue(g.verify_git_publication([spec],destination=finalparent,backend=backend,root_paths=finals));self.assertEqual([p.read_bytes() for p in indexes],before_indexes,'fixed verification cannot rewrite generated Git index stat caches');self.assertEqual((finals['one']/'repo/.git/worktrees/linked/gitdir').read_text(),str(finals['two']/'linked/.git')+'\n');self.assertNotIn(str(stage),(finals['two']/'linked/.git').read_text())
   with self.assertRaises(SafeError):backend._config(finals['one']/'repo/.git',finals['one']/'repo/.git')
   with self.assertRaises(SafeError):g.verify_git_publication([spec],destination=finalparent,backend=backend,root_paths={'one':finals['one']})
   with self.assertRaises(SafeError):g.verify_git_publication([spec],destination=finalparent,backend=backend,root_paths={**finals,'extra':root/'extra'})
