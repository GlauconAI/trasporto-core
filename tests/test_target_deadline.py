"""TARGET fixed-verifier total-budget regressions; cipher double is unit-only.

Parent monkeypatches do not observe the isolated verifier's hashes. Assertions
therefore bind the fixed worker argv/request/budget and a real bounded child.
"""
import copy,json,os,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from trasporto import restore,transport,capture_backends
from trasporto.integrity import SafeError,digest
from restore_unit_fixtures import fixture_at,fake_unseal,projection_fixture

class TargetDeadline(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.f=fixture_at(self.root)
    def call(self):
        with patch.object(restore,'unseal_file',side_effect=fake_unseal):
            return restore.restore_layers(self.f['plan'],trusted_plan_digest=digest(self.f['plan']),backends=self.f['backends'])
    def boundary(self,remaining,mutate=None):
        real=restore._RestoreRun.boundary
        def boundary(run,phase):
            real(run,phase)
            if phase=='after-all-plaintext':
                if remaining is not None:run.deadline=time.monotonic()+remaining
                if mutate:mutate(run)
        return boundary
    def test_subsecond_remaining_refuses_before_direct_or_child_full_scan(self):
        with patch.object(restore._RestoreRun,'boundary',self.boundary(.5)),patch.object(restore,'verify_capture_set',wraps=restore.verify_capture_set) as direct,patch.object(capture_backends,'run_bounded',wraps=capture_backends.run_bounded) as worker:
            with self.assertRaises(SafeError):self.call()
        direct.assert_not_called();worker.assert_not_called();self.assertFalse((self.root/'restored').exists())
    def test_exhausted_budget_never_enters_full_verifier(self):
        with patch.object(restore._RestoreRun,'boundary',self.boundary(-.1)),patch.object(restore,'verify_capture_set',wraps=restore.verify_capture_set) as direct,patch.object(capture_backends,'run_bounded',wraps=capture_backends.run_bounded) as worker:
            with self.assertRaises(SafeError):self.call()
        direct.assert_not_called();worker.assert_not_called();self.assertFalse((self.root/'restored').exists())
    def test_success_invokes_fixed_complete_verifier_with_unchanged_raw_policy(self):
        real=capture_backends.run_bounded;seen=[]
        def worker(argv,output,**kw):
            request=json.loads(Path(argv[-1]).read_text());seen.append((argv,request,copy.deepcopy(kw['budgets'])))
            return real(argv,output,**kw)
        with patch.object(capture_backends,'run_bounded',side_effect=worker),patch.object(restore,'verify_capture_set',wraps=restore.verify_capture_set) as direct:result=self.call()
        self.assertFalse(result['committed']);direct.assert_not_called();self.assertEqual(len(seen),1)
        argv,request,b=seen[0];self.assertIn('_verify_source_capture_worker',argv[4]);self.assertEqual(argv[1:3],['-I','-B'])
        self.assertEqual(request['capture']['manifest'],self.f['manifest']['capture_set']['document'])
        self.assertEqual(request['policy']['capture_policy'],self.f['backends']['execution_context'].capture_policy)
        self.assertLessEqual(b['deadline_seconds'],self.f['policy']['budgets']['command_seconds'])
        self.assertEqual((self.root/'restored/state/note.txt').read_bytes(),b'generated fixture\n')
    def test_last_payload_tampered_after_decryption_is_rejected_by_complete_child(self):
        # All per-shard/full-payload checks already passed; corrupt the final
        # semantic payload only at the full-capture-verification boundary.
        def corrupt(run):
            path=run.payload_root/'semantic-payloads/0.payload';path.write_bytes(b'altered final payload')
        with patch.object(restore._RestoreRun,'boundary',self.boundary(None,corrupt)),patch.object(capture_backends,'run_bounded',wraps=capture_backends.run_bounded) as worker:
            with self.assertRaises(SafeError):self.call()
        self.assertEqual(worker.call_count,1);self.assertFalse((self.root/'restored').exists())
    def slow_child(self,delay):
        real=capture_backends.run_bounded;seen=[];stops=[];stop=transport._stop_owned_process
        def worker(argv,output,**kw):
            seen.append(copy.deepcopy(kw['budgets']));argv=list(argv)
            # Delay only the trusted fixed verifier child, not parent hashes.
            self.assertIn('_verify_source_capture_worker',argv[4]);argv[4]='import time;time.sleep('+str(delay)+');'+argv[4]
            return real(argv,output,**kw)
        def stopped(process,**kw):
            stops.append((process.returncode,kw.get('ownership')));return stop(process,**kw)
        start=time.monotonic()
        with patch.object(restore._RestoreRun,'boundary',self.boundary(1.8)),patch.object(capture_backends,'run_bounded',side_effect=worker),patch.object(capture_backends,'_stop_owned_process',side_effect=stopped):
            with self.assertRaises(SafeError):self.call()
        self.assertEqual(len(seen),1);self.assertEqual(seen[0]['deadline_seconds'],1)
        self.assertLess(time.monotonic()-start,3.5);self.assertEqual(len(stops),1)
        self.assertIsNone(stops[0][0]);self.assertIsNotNone(stops[0][1]);self.assertFalse((self.root/'restored').exists())
    def test_real_slow_fixed_verifier_is_bounded_and_retained_identity_reaped(self):self.slow_child(4.25)
    def test_real_hung_fixed_verifier_is_bounded_and_never_publishes(self):self.slow_child(30)

class NestedProjectionDeadline(unittest.TestCase):
    def test_independent_projection_readbacks_share_one_remaining_budget(self):
        import trasporto.quarantine as q
        with tempfile.TemporaryDirectory() as d:
            raw,_,_,backend,context,cp=projection_fixture(Path(d))
            backend.projection_context.budgets['deadline_seconds']=2
            clock=time.monotonic;offset=[0.];seen=[]
            backend.projection_context.deadline=clock()+2
            valid=q.describe(raw,budgets=cp['budgets'])
            def describe(path,*,budgets):
                seen.append(budgets['deadline_seconds']);offset[0]+=3
                return valid
            with patch.object(q,'describe',side_effect=describe),patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]):
                with self.assertRaises(SafeError):restore.verify_projection_readback(raw,raw,context=context,backend=backend)
            self.assertEqual(len(seen),1,'second independent readback restarted expired budget')
    def test_projection_transform_does_not_start_worker_after_raw_readback_exhausts_budget(self):
        import trasporto.quarantine as q
        with tempfile.TemporaryDirectory() as d:
            raw,_,_,backend,context,cp=projection_fixture(Path(d));b=copy.deepcopy(cp['budgets']);b['deadline_seconds']=2
            clock=time.monotonic;offset=[0.]
            def describe(*a,**kw):offset[0]+=3;return {'readback':{}}
            with patch.object(q,'describe',side_effect=describe),patch.object(capture_backends,'run_bounded',side_effect=SafeError('unexpected-worker')) as worker,patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]):
                with self.assertRaises(SafeError):q.project_cache(raw,raw.parent/'fresh.sqlite',budgets=b,namespace_guard=lambda *a:None)
            worker.assert_not_called()
    def test_expired_projection_verification_retains_owned_output_as_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            raw,_,_,backend,context,cp=projection_fixture(Path(d));destination=raw.parent/'derived.sqlite'
            clock=time.monotonic;offset=[0.]
            def expired(*a,**kw):offset[0]+=cp['budgets']['deadline_seconds']+1;raise SafeError('budget-exceeded')
            with patch.object(restore,'verify_projection_readback',side_effect=expired),patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]):
                with self.assertRaisesRegex(SafeError,'cleanup-unknown'):restore.project_quarantine(raw,destination,context=context,backend=backend)
            self.assertTrue(destination.exists(),'expired cleanup must preserve unknown owned output')


from trasporto import quarantine as q,capture_backends as cb

class NestedReadbackDeadline(unittest.TestCase):
 def test_raw_restore_does_not_start_next_worker_after_verify_exhausts_budget(self):
  with tempfile.TemporaryDirectory() as d:
   raw,_,_,_,_,cp=projection_fixture(Path(d));b=copy.deepcopy(cp['budgets']);b['deadline_seconds']=2
   receipt=q.describe(raw,budgets=cp['budgets']);receipt['artifact'].pop('path',None);clock=time.monotonic;offset=[0.]
   def verified(*a,**kw):offset[0]+=3;return receipt
   with patch.object(q,'verify',side_effect=verified),patch.object(q,'_run_worker',side_effect=SafeError('unexpected-worker')) as worker,patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]):
    with self.assertRaises(SafeError):q.restore_raw(raw,raw.parent/'fresh.sqlite',receipt,budgets=b)
   worker.assert_not_called()
 def test_raw_verifier_hash_time_is_not_reissued_to_readback_worker(self):
  with tempfile.TemporaryDirectory() as d:
   raw,_,_,_,_,cp=projection_fixture(Path(d));b=copy.deepcopy(cp['budgets']);b['deadline_seconds']=2
   receipt=q.describe(raw,budgets=cp['budgets']);receipt['artifact'].pop('path',None);clock=time.monotonic;offset=[0.];metadata=q._metadata
   def slow(*a,**kw):value=metadata(*a,**kw);offset[0]+=3;return value
   with patch.object(q,'_metadata',side_effect=slow),patch.object(q,'describe',side_effect=SafeError('unexpected-worker')) as worker,patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]):
    with self.assertRaises(SafeError):q.verify(raw,receipt,budgets=b)
   worker.assert_not_called()
 def test_official_verifier_hash_time_is_not_reissued_to_readback_worker(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);raw,_,_,_,_,cp=projection_fixture(root);db={'database_id':'global','key':{'root_id':'state','path':'openclaw.sqlite'},'database_type':'global','provider_id':'official-openclaw-v1','schema_contract_digest':'a'*64,'agent_id':None}
   db['required']=True;b=copy.deepcopy(cp['budgets']);b['deadline_seconds']=2;clock=time.monotonic;offset=[0.];metadata=cb._metadata
   def slow(*a,**kw):value=metadata(*a,**kw);offset[0]+=3;return value
   with patch.object(cb,'_metadata',side_effect=slow),patch.object(cb,'run_bounded',side_effect=SafeError('unexpected-worker')) as worker,patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]):
    with self.assertRaises(SafeError):cb.readback_database(raw,db,budgets=b,scratch_root=root)
   worker.assert_not_called()
 def test_describe_does_not_hash_artifact_after_worker_exhausts_budget(self):
  with tempfile.TemporaryDirectory() as d:
   raw,_,_,_,_,cp=projection_fixture(Path(d));b=copy.deepcopy(cp['budgets']);b['deadline_seconds']=2;clock=time.monotonic;offset=[0.];metadata=q._metadata;hashes=[]
   def expired(*a,**kw):offset[0]+=3;return {'readback':{}}
   def hashed(*a,**kw):value=metadata(*a,**kw);hashes.append(value);return value
   with patch.object(q,'_run_worker',side_effect=expired),patch.object(q,'_metadata',side_effect=hashed),patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]):
    try:q.describe(raw,budgets=b)
    except SafeError:pass
   self.assertEqual(hashes,[],'full artifact hash completed after readback budget expired')
 def test_git_subsecond_remaining_does_not_inflate_to_one_second_worker(self):
  from trasporto.git_restore import GitBackend,tool_metadata
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);raw,_,_,backend,context,cp=projection_fixture(root);tool=Path(sys.executable).resolve()
   git=GitBackend(tool,tool_sha256=tool_metadata(tool)['sha256'],environment={'HOME':str(root),'TMPDIR':str(root),'PATH':os.defpath},timeout=10,max_stdout_bytes=1000000,execution_context=backend.projection_context.capture,scratch_parent=root,budgets=cp['budgets']);git.deadline=time.monotonic()+.5
   with patch.object(cb,'run_bounded',side_effect=SafeError('unexpected-worker')) as worker:
    with self.assertRaises(SafeError):git._command(['--version'],cwd=root)
   worker.assert_not_called()

class TargetParentHashDeadline(unittest.TestCase):
 def test_last_plaintext_hash_consumes_outer_budget_before_any_further_hash(self):
  from restore_unit_fixtures import fixture_at,fake_unseal
  from trasporto import restore
  from trasporto.integrity import digest
  with tempfile.TemporaryDirectory() as d:
   f=fixture_at(Path(d));last=f['manifest']['transfer']['payloads'][-1]['file']['path'];clock=time.monotonic;offset=[0.];runs=[];after=[];metadata=restore._metadata;initialize=restore._RestoreRun.__init__
   def init(run,*a,**kw):initialize(run,*a,**kw);runs.append(run)
   def hashed(path,*a,**kw):
    value=metadata(path,*a,**kw)
    if runs and str(path).endswith('/payloads/'+last):offset[0]+=runs[0].deadline-(clock()+offset[0])+1
    elif runs and clock()+offset[0]>=runs[0].deadline:after.append(str(path))
    return value
   with patch.object(restore._RestoreRun,'__init__',init),patch.object(restore,'_metadata',side_effect=hashed),patch.object(restore,'unseal_file',side_effect=fake_unseal),patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]):
    with self.assertRaises(SafeError):restore.restore_layers(f['plan'],trusted_plan_digest=digest(f['plan']),backends=f['backends'])
   self.assertEqual(after,[],'controller completed another hash after the last payload exhausted outer deadline')
   self.assertFalse(Path(f['policy']['output_root']).exists())
