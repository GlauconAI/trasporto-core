"""Reachable selected Git tool hash retains the enclosing remaining deadline."""
import hashlib,os,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from trasporto import git_restore as g
from trasporto.integrity import SafeError
from capture_fixtures import inputs,execution
class GitDeadline(unittest.TestCase):
 def test_current_tool_bulk_hash_stops_after_expiring_real_chunk(self):
  with tempfile.TemporaryDirectory() as t:
   root=Path(t);p,i,c,cp=inputs(root);ctx,store=execution(root,i,cp);tool=root/'selected-git';tool.write_bytes(b'x'*(65536*4));tool.chmod(0o700);b=g.GitBackend(tool,tool_sha256=g.tool_metadata(tool)['sha256'],environment={'HOME':str(root),'TMPDIR':str(root),'PATH':os.defpath},timeout=10,max_stdout_bytes=10000,execution_context=ctx,scratch_parent=root,budgets=cp['budgets']);real=hashlib.sha256;updates=[]
   class SlowRealHash:
    def __init__(self,*a,**kw):self.h=real(*a,**kw)
    def update(self,data):
     self.h.update(data);updates.append(len(data))
     if len(updates)==1:time.sleep(.05)
    def hexdigest(self):return self.h.hexdigest()
   b.deadline=time.monotonic()+.01
   with patch.object(g.hashlib,'sha256',SlowRealHash),self.assertRaisesRegex(SafeError,'budget-exceeded'):b.check_identity()
   self.assertEqual(updates,[65536])
 def test_actual_git_config_bulk_hash_uses_remaining_deadline(self):
  with tempfile.TemporaryDirectory() as t:
   import sys
   root=Path(t);p,i,c,cp=inputs(root);ctx,store=execution(root,i,cp);tool=Path(sys.executable).resolve();b=g.GitBackend(tool,tool_sha256=g.tool_metadata(tool)['sha256'],environment={'HOME':str(root),'TMPDIR':str(root),'PATH':os.defpath},timeout=10,max_stdout_bytes=1000000,execution_context=ctx,scratch_parent=root,budgets=cp['budgets']);admin=root/'admin';admin.mkdir();(admin/'config').write_bytes(b'#'+b'x'*(65536*4)+b'\n');real=hashlib.sha256;updates=[];commands=[]
   class SlowRealHash:
    def __init__(self,*a,**kw):self.h=real(*a,**kw)
    def update(self,data):
     self.h.update(data);updates.append(len(data))
     if len(updates)==1:time.sleep(.05)
    def hexdigest(self):return self.h.hexdigest()
   def command(*a,**kw):commands.append(a);raise SafeError('budget-exceeded')
   b.deadline=time.monotonic()+.01
   with patch.object(g.hashlib,'sha256',SlowRealHash),patch.object(b,'_command',side_effect=command),self.assertRaisesRegex(SafeError,'budget-exceeded'):b._config(admin,admin)
   self.assertEqual(updates,[65536]);self.assertEqual(commands,[])
 def test_real_fixed_child_expiry_starts_no_stdout_read(self):
  import trasporto.capture_backends as cb
  with tempfile.TemporaryDirectory() as t:
   root=Path(t);p,i,c,cp=inputs(root);ctx,store=execution(root,i,cp);tool=Path('/usr/bin/git');b=g.GitBackend(tool,tool_sha256=g.tool_metadata(tool)['sha256'],environment={'HOME':str(root),'TMPDIR':str(root),'PATH':os.defpath},timeout=10,max_stdout_bytes=1000000,execution_context=ctx,scratch_parent=root,budgets=cp['budgets']);real=cb.run_bounded;real_read=Path.read_bytes;reads=[]
   def child(*a,**kw):
    result=real(*a,**kw);time.sleep(1.3);return result
   def read(path):
    if path.name=='stdout':reads.append(str(path))
    return real_read(path)
   b.deadline=time.monotonic()+1.2
   with patch.object(cb,'run_bounded',side_effect=child),patch.object(Path,'read_bytes',read),self.assertRaises(SafeError):b._command(['--version'],cwd=root)
   self.assertEqual(reads,[],'completed child cannot start a new stdout read after expiry')
