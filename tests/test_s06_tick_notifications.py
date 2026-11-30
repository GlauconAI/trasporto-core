"""Version3.2 complete frames replace only unfrozen v2 wake-token oracles.

All14 original attack intentions remain: allocation-before-pipe, descriptor
closure, order/extra/EOF, expired-I/O, fulltick, child corruption, incomplete
frame, terminal collection, post-reader tamper, default compatibility, partial
writes, parent corruption, second-pipe failure and replacedFD retention.
"""
import os,subprocess,time,unittest,tempfile,sys,threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from trasporto import s06_validation as fixed,capture_backends as cb
from trasporto.integrity import SafeError,canonical
class TickNotifications(unittest.TestCase):
 def pair(self,*,selected=1000000,native=1000000):
  return SimpleNamespace(bytes=0,items=0,deadline=time.monotonic()+2,selected={'max_document_bytes':selected},caps={k:(64 if k=='max_depth' else 64*1024*1024 if k=='max_memory_bytes' else native) for k in fixed._IPC_CAP_NAMES if k!='max_document_bytes'},rounds=[])
 def test_cap_reservation_precedes_any_pipe_creation(self):
  with patch.object(os,'pipe',side_effect=AssertionError('pipe before cap')),self.assertRaises(SafeError):fixed._TickChannel(self.pair(native=65))
 def test_38_reserved_bytes_items_and_closed_noninheritable_descriptors(self):
  p=self.pair();n=fixed._TickChannel(p)
  try:
   self.assertEqual((p.bytes,p.items),(66+fixed._IPC_STDOUT_BYTES,14));self.assertEqual(len(n.identities),4)
   for fd in n.identities:self.assertFalse(os.get_inheritable(fd));self.assertFalse(os.get_blocking(fd))
  finally:n.close()
  for fd in n.identities:
   with self.assertRaises(OSError):os.fstat(fd)
 def test_wrong_extra_outoforder_and_early_eof_never_healthy(self):
  for data in (b'X\n',b'{}\n{}\n{}\n',b''):
   with self.subTest(data=data):
    n=fixed._TickChannel(self.pair())
    try:
     if data:os.write(n.child_write,data)
     n.started()
     with self.assertRaises(SafeError):n._decode(n._read_frame(n.read))
    finally:n.close()
 def test_expired_hint_wait_starts_no_select_or_read(self):
  n=fixed._TickChannel(self.pair());n.deadline=time.monotonic()-1
  try:
   with patch.object(fixed.select,'select',side_effect=AssertionError('late select')),patch.object(os,'read',side_effect=AssertionError('late read')),self.assertRaisesRegex(SafeError,'budget-exceeded'):n._read_frame(n.read)
  finally:n.close()

class TickNotificationIntegration(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  from s06_fixtures import materialization_fixture,materialization_controls
  cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name);cls.f=materialization_fixture(cls.root,root_count=1);cls.c=materialization_controls(cls.f)
 @classmethod
 def tearDownClass(cls):cls.temp.cleanup()
 def setUp(self):
  import copy
  from s06_fixtures import materialization_backend
  self.b=materialization_backend(self.f,self.c);self.b.material_plan=copy.deepcopy(self.c.plan);self.b.supplied_evidence=copy.deepcopy(self.c.evidence);self.b.budgets=copy.deepcopy(self.f.materialization_policy['budgets']);self.b.deadline=time.monotonic()+5
  self.channels=[];self.children=[];self.threads=[];real_init=fixed._TickChannel.__init__;self.real_spawn=subprocess.Popen;self.real_start=threading.Thread.start
  def init(n,pair):real_init(n,pair);self.channels.append(n)
  def spawn(argv,*a,**kw):
   child=self.real_spawn(argv,*a,**kw)
   if len(argv)>4 and '_paired_materialization_snapshot_worker' in argv[4]:self.children.append(child)
   return child
  def start(thread):
   if thread.name=='trasporto-s06-current-watchdog':self.threads.append(thread)
   return self.real_start(thread)
  self.patches=[patch.object(fixed._TickChannel,'__init__',init),patch.object(subprocess,'Popen',side_effect=spawn),patch.object(threading.Thread,'start',start)]
  for p in self.patches:p.start()
  self.addCleanup(self.collected)
 def collected(self):
  for p in reversed(self.patches):p.stop()
  self.assertTrue(all(not t.is_alive() for t in self.threads));self.assertTrue(all(c.returncode is not None for c in self.children))
  for n in self.channels:
   self.assertEqual(set(n.identities),n.closed)
   for fd in n.identities:
    with self.assertRaises(OSError):os.fstat(fd)
 def injected(self,code,*,spawnfail=False):
  real=subprocess.Popen
  def spawn(argv,*a,**kw):
   if len(argv)>4 and '_paired_materialization_snapshot_worker' in argv[4]:
    if spawnfail:raise OSError('injected owned spawn failure')
    argv=list(argv);argv[4]=argv[4].replace(';from trasporto',';exec('+repr(code)+');from trasporto',1)
   return real(argv,*a,**kw)
  return patch.object(subprocess,'Popen',side_effect=spawn)
 def test_real_complete_tick_has_exact_hint_counts_and_closes_all_fds(self):
  self.b.tick('frame-positive');self.assertEqual(len(self.channels),1);n=self.channels[0];self.assertEqual((n.sent,n.accepted,n.complete_frames,n.eof),(12,26,26,True));self.assertIn(n.write,n.closed)
 def test_wrong_extra_outoforder_hints_call_no_freeze_reader(self):
  old=self.f.context.freeze_observer;calls=[];self.f.context.freeze_observer=lambda *a:calls.append('freeze');self.addCleanup(lambda:setattr(self.f.context,'freeze_observer',old))
  for kind in ('wrong','extra','order','replay'):
   with self.subTest(kind=kind):
    self.b.deadline=time.monotonic()+3
    alteration={'wrong':"message['stage']='unknown'",'order':"message['stage']='guard'",'replay':"message['request_digest']='0'*64",'extra':"pass"}[kind]
    code="import os\nfrom trasporto import s06_validation as f\ndef send(self,message):\n "+alteration+"\n data=f.canonical(message)+b'\\n'\n os.write(2,data"+("*3" if kind=='extra' else '')+")\n raise SystemExit(3)\nf._ChildTickChannel.send=send\n"
    with self.injected(code),self.assertRaises(SafeError):self.b.tick('bad-frame')
  self.assertEqual(calls,[])
 def test_valid_hint_cannot_authenticate_partial_file(self):
  old=self.f.context.freeze_observer;calls=[];self.f.context.freeze_observer=lambda *a:calls.append('freeze');self.addCleanup(lambda:setattr(self.f.context,'freeze_observer',old));self.b.deadline=time.monotonic()+.7
  code="import os,time\nfrom trasporto import s06_validation as f\ndef send(self,message):os.write(2,b'{');time.sleep(2)\nf._ChildTickChannel.send=send\n"
  with self.injected(code),self.assertRaises(SafeError):self.b.tick('partial-frame')
  self.assertEqual(calls,[])
 def test_spawnfail_crash_missing_hint_expiry_and_fault_abort_close_all(self):
  for kind in ('spawnfail','crash','missing','expiry','fault'):
   with self.subTest(kind=kind):
    self.b.deadline=time.monotonic()+(.5 if kind=='expiry' else 3)
    code={'spawnfail':'','crash':'raise SystemExit(4)','missing':"from trasporto import s06_validation as f\nf._ChildTickChannel.send=lambda self,message:None\n",'expiry':'import time;time.sleep(2)','fault':''}[kind]
    self.b.fault=(lambda *a:(_ for _ in ()).throw(SafeError('fixed-fault'))) if kind=='fault' else None
    with self.injected(code,spawnfail=kind=='spawnfail'),self.assertRaises(SafeError):self.b.tick('frame-'+kind)
 def test_hints_never_replace_post_reader_complete_sealed_integrity(self):
  real_reader=self.b.guard_reader;identity=[];real_identity=self.b.target_identity_reader;self.b.target_identity_reader=lambda:(identity.append(True),real_identity())[1]
  def reader():
   value=real_reader();root=Path(self.children[-1].args[-2]).parent;file=root/'request.json';data=file.read_bytes();file.write_bytes(data.replace(b'"phase":',b'"Phase":',1));return value
  self.b.guard_reader=reader
  with self.assertRaises(SafeError):self.b.tick('tamper-reader')
  self.assertEqual(identity,[])
 def test_default_run_bounded_keeps_stdin_eof_and_stderr_devnull(self):
  with tempfile.TemporaryDirectory() as t:
   root=Path(t);output=root/'stdout';code="import os;assert os.read(0,1)==b'';os.write(2,b'discarded');print('ok')"
   cb.run_bounded([sys.executable,'-I','-B','-c',code],output,environment={'PATH':os.defpath},cwd=root,budgets=self.f.capture_policy['budgets'],scratch_root=root)
   self.assertEqual(output.read_bytes(),b'ok\n')
 def test_late_hints_keep_complete_files_and_final_counts(self):
  code="import time\nfrom trasporto import s06_validation as f\nreal=f._PipeLedger._write_all\ndef write(self,fd,data):\n middle=max(1,len(data)//2);real(self,fd,data[:middle]);time.sleep(.005);return real(self,fd,data[middle:])\nf._PipeLedger._write_all=write\n"
  with self.injected(code):self.b.tick('partial-positive')
  self.assertEqual((self.channels[-1].sent,self.channels[-1].accepted),(12,26))
 def test_wrong_parent_hint_refuses_before_guard_reader(self):
  called=[];real=self.b.guard_reader;self.b.guard_reader=lambda:(called.append(True),real())[1]
  def wrong(n,proof,message,data):
   message=dict(message,request_digest='0'*64);n._write_all(n.write,canonical(message)+b'\n');n.sent+=1
  with patch.object(fixed._TickChannel,'send',wrong),self.assertRaises(SafeError):self.b.tick('wrong-parent-frame')
  self.assertEqual(called,[])
 def test_second_pipe_creation_failure_closes_first_owned_pipe(self):
  real=os.pipe;fds=[]
  def pipe():
   if fds:raise OSError('second owned pipe failed')
   value=real();fds.extend(value);return value
  with patch.object(os,'pipe',side_effect=pipe),self.assertRaises(OSError):fixed._TickChannel(TickNotifications().pair())
  self.assertEqual(len(fds),2)
  for fd in fds:
   with self.assertRaises(OSError):os.fstat(fd)
 def test_replaced_fd_is_refused_and_never_blindly_closed(self):
  n=fixed._TickChannel(TickNotifications().pair());other_read,other_write=os.pipe();os.set_blocking(other_read,False);os.set_inheritable(other_read,False);os.dup2(other_read,n.read,inheritable=False)
  try:
   with self.assertRaisesRegex(SafeError,'backend-cleanup-unknown'):n._read_frame(n.read)
   with self.assertRaisesRegex(SafeError,'backend-cleanup-unknown'):n.close()
   self.assertEqual(os.fstat(n.read).st_ino,os.fstat(other_read).st_ino)
  finally:
   os.close(n.read);os.close(other_read);os.close(other_write)
   self.assertEqual(n.closed,set(n.identities)-{n.read},'production must retain unknown replacement identity')
   for fd in n.identities:
    with self.assertRaises(OSError):os.fstat(fd)
   self.channels.remove(n)

class CompleteFrameAllocation(unittest.TestCase):
 def ledger(self,*,byte_limit=1000000,item_limit=1000000,depth=64):
  n=fixed._PipeLedger();n.deadline=time.monotonic()+2;n.configure((64*1024*1024,byte_limit,item_limit,depth,byte_limit,byte_limit,byte_limit,byte_limit));n.bytes=n.items=0;n.receive_count=26;return n
 def test_incremental_lexical_bounds_exact_and_one_short(self):
  value={'quoted':'brace} [ Unicode雪 " slash\\','values':[True,None,-1.25,{'key':'value'}]};data=canonical(value)+b'\n'
  def count(x):return 1+sum(count(v) for v in (x.values() if type(x) is dict else x if type(x) is list else ()))
  nodes=count(value)
  for size in (1,2,7,len(data)):
   n=self.ledger(byte_limit=len(data),item_limit=nodes);scan=fixed._JsonAllocation(n,len(data))
   for i in range(0,len(data),size):scan.feed(data[i:i+size])
   scan.finish();self.assertEqual((n.bytes,n.items),(len(data),nodes))
  for options in ({'byte_limit':len(data)-1},{'item_limit':nodes-1},{'depth':2}):
   with self.subTest(options=options),self.assertRaisesRegex(SafeError,'budget-exceeded'):
    n=self.ledger(**options);n._feed(data)
   self.assertEqual(n.buffer,bytearray(),'no overbudget bytes appended to retained buffer')
 def test_decode_rejects_duplicate_nonfinite_noncanonical_extra_and_trailing(self):
  base={'schema':'trasporto-s06-current-message-v1','request_digest':'0'*64,'phase':'test','stage':'freeze','kind':'need','value':None};valid=canonical(base)+b'\n';n=self.ledger();self.assertEqual(n._decode(valid),base)
  for data in (valid.replace(b'"value":null',b'"value":null,"value":null'),valid.replace(b'null',b'NaN'),b' '+valid,valid+b'{}\n',valid[:-1],canonical(dict(base,extra=True))+b'\n'):
   with self.subTest(data=data),self.assertRaises(SafeError):n._decode(data)
  with self.assertRaises(SafeError):n._feed(b'{}\n{}\n{}\n')
 def test_invalid_allocation_domains_refuse_before_any_buffer(self):
  valid=[64000000,1000000,100000,64,1000000,1000000,1000000,1000000]
  for i,bad in ((0,True),(1,0),(2,-1),(3,257),(7,8*1024*1024+1)):
   values=list(valid);values[i]=bad;n=fixed._PipeLedger()
   with self.subTest(i=i,bad=bad),self.assertRaises(SafeError):n.configure(values)
   self.assertFalse(hasattr(n,'buffer'))
 def test_eof_waits_for_true_halfclose_and_rejects_delayed_trailing(self):
  for trailing in (False,True):
   n=self.ledger();r,w=os.pipe();os.set_blocking(r,False);n.identities={r:n._descriptor(r)};errors=[]
   def finish():
    try:
     time.sleep(.02)
     if trailing:os.write(w,b'x')
    except BaseException as exc:errors.append(exc)
    finally:os.close(w)
   t=threading.Thread(target=finish);t.start();began=time.monotonic()
   try:
    if trailing:
     with self.assertRaises(SafeError):n._eof(r)
    else:n._eof(r);self.assertTrue(n.eof)
    self.assertGreater(time.monotonic()-began,.01,'EAGAIN cannot count as EOF')
   finally:t.join();os.close(r)
   self.assertEqual(errors,[])
 def test_same_pipe_inode_wrong_access_direction_is_refused_before_io(self):
  n=fixed._TickChannel(TickNotifications().pair());os.dup2(n.child_write,n.read,inheritable=False)
  try:
   self.assertEqual(os.fstat(n.read).st_ino,os.fstat(n.child_write).st_ino)
   with self.assertRaisesRegex(SafeError,'backend-cleanup-unknown'):n._check_fd(n.read)
  finally:
   # Test alone owns the wrong-direction dup. Production must not claim it
   # is the original readable endpoint just because the pipe inode matches.
   os.close(n.read);n.closed.add(n.read);n.close()

class PairPassEquivalence(TickNotificationIntegration):
 # Inherit setup/collection only; loader excludes inherited cases explicitly
 # below, so the14 mapped intentions retain one method each.
 def test_one_pass_walks_ancestors_once_before_and_after_all_fixed_rounds(self):
  original=self.b.guard_reader;observations=[]
  def reader():
   value=original();proof=self.channels[-1].pair.rounds[-1];paths=[];hashes=[];real_path=fixed.safe_path;real_metadata=fixed._protocol_metadata
   def path(p,**kw):paths.append(Path(p));return real_path(p,**kw)
   def metadata(p,*a,**kw):hashes.append(Path(p));return real_metadata(p,*a,**kw)
   with patch.object(fixed,'safe_path',path),patch.object(fixed,'_protocol_metadata',metadata):proof._known_nodes()
   relevant=[p for p in paths if p==proof.tree.root or p in [r.root for r in proof.pair.rounds]]
   observations.append((len(relevant),len(hashes),len(proof.pair.rounds)))
   return value
  self.b.guard_reader=reader;self.b.tick('pass-equivalence')
  self.assertTrue(observations)
  for walks,hashes,rounds in observations:self.assertEqual(walks,2);self.assertEqual(hashes,rounds)
 def test_pair_root_replacement_during_reader_retains_unknown_and_calls_no_identity(self):
  original=self.b.guard_reader;later=[];self.b.target_identity_reader=lambda:later.append('identity');moved=[]
  def reader():
   value=original();root=self.channels[-1].pair.tree.root;target=root.with_name(root.name+'-test-retained');root.rename(target);root.mkdir(mode=0o700);moved.append((root,target));return value
  self.b.guard_reader=reader
  with self.assertRaises(SafeError):self.b.tick('pair-root-replaced')
  self.assertEqual(later,[]);self.assertTrue(moved)
  for replacement,retained in moved:self.assertTrue(replacement.is_dir());self.assertTrue(retained.is_dir())

 def test_unknown_leaf_created_during_request_hash_refuses_before_pass_returns(self):
  original=self.b.guard_reader;later=[];refused=[];self.b.target_identity_reader=lambda:later.append('identity')
  def reader():
   value=original();proof=self.channels[-1].pair.rounds[-1];real=fixed._protocol_metadata;created=[]
   def metadata(p,*a,**kw):
    result=real(p,*a,**kw)
    if not created:
     leaf=proof.root/'unknown-during-pass';fd=os.open(leaf,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd);created.append(leaf)
    return result
   with patch.object(fixed,'_protocol_metadata',metadata):
    try:proof._known_nodes()
    except SafeError:refused.append(True)
    else:refused.append(False)
   raise SafeError('test-current-pass-tamper')
  self.b.guard_reader=reader
  with self.assertRaises(SafeError):self.b.tick('pair-pass-mutated')
  self.assertEqual(later,[]);self.assertEqual(refused,[True],'refusal must occur inside SAME pass, not later cleanup')

# Do not duplicate inherited integration methods in the new equivalence class.
for _name in tuple(TickNotificationIntegration.__dict__):
 if _name.startswith('test_'):setattr(PairPassEquivalence,_name,None)
