"""Regression boundaries for SOURCE admission/publication and retained-child cleanup.

Publication sealing uses a labeled unit-only cipher double; native interoperability
is exercised separately by the real generated full chain.
"""
import copy,os,signal,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from trasporto.integrity import SafeError
from restore_unit_fixtures import fixture_at
from trasporto.git_restore import GitBackend,tool_metadata,CONFIG_POLICY,capture_repositories
from trasporto.layers import seal_layers
from trasporto import transport,capture_backends


class SourceBoundaries(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.f=fixture_at(self.root)
        self.cp=self.f['backends']['execution_context'].capture_policy
        self.capture={'root':self.cp['output_root'],'manifest':self.f['manifest']['capture_set']['document'],'trusted_sha256':self.f['policy']['trusted_capture_set_sha256']}
        self.supplement={'root':str(self.root/'supplement-output'),'document':self.f['manifest']['source_supplement']['document']}
        tool=Path(sys.executable).resolve()
        self.git=GitBackend(tool,tool_sha256=tool_metadata(tool)['sha256'],environment={'HOME':str(self.root),'TMPDIR':str(self.root),'PATH':os.defpath},timeout=10,max_stdout_bytes=10**6,execution_context=self.f['context'],scratch_parent=self.root,budgets=self.cp['budgets'])

    def call(self,api,output,*,binding=None):
        binding=binding or self.cp['binding']
        if api=='capture':
            return capture_repositories(self.f['profile'],self.f['inventory'],capture=self.capture,policy={'schema':'trasporto-source-supplement-policy-v1','binding':binding,'capture_policy':self.cp,'output_root':str(output),'git_configuration_policy_digest':CONFIG_POLICY,'repositories':[]},backend=self.git)
        return seal_layers(self.capture,self.supplement,policy={'schema':'trasporto-seal-policy-v1','binding':binding,'capture_policy':self.cp,'output_root':str(output),'recipient':'unit-recipient','chunk_bytes':10000,'max_ciphertext_bytes':100000},backend=self.f['backends']['age-native-v1'])

    def no_bulk(self,api):
        events=[];real=transport._metadata;capture_root=Path(self.capture['root']);source=self.root/'source-state'
        def metadata(path,*a,**kw):
            if capture_root in Path(path).parents or source in Path(path).parents or Path(self.supplement['root']) in Path(path).parents:events.append(str(path))
            return real(path,*a,**kw)
        output=self.root/('refused-'+api)
        import trasporto.inventory as inventory_module
        with patch.object(transport,'_metadata',side_effect=metadata),patch.object(inventory_module,'inventory',wraps=inventory_module.inventory) as scan,patch.object(capture_backends,'run_bounded',wraps=capture_backends.run_bounded) as worker:
            with self.assertRaises(Exception) as caught:self.call(api,output)
        self.assertIsInstance(caught.exception,SafeError)
        self.assertEqual(events,[],'bulk file hashing occurred before source refusal')
        scan.assert_not_called();worker.assert_not_called();self.assertFalse(output.exists())

    def test_stale_current_refuses_before_any_capture_hash_or_scan(self):
        self.f['context'].current_reader=lambda:{'head':None}
        for api in ('capture','seal'):
            with self.subTest(api=api):self.no_bulk(api)

    def test_wrong_packet_refuses_before_any_capture_hash_or_scan(self):
        Path(self.cp['binding']['packet']['canonical_path']).write_bytes(b'changed packet')
        for api in ('capture','seal'):
            with self.subTest(api=api):self.no_bulk(api)

    def test_missing_current_reader_refuses_before_any_capture_hash_or_scan(self):
        self.f['context'].current_reader=None
        for api in ('capture','seal'):
            with self.subTest(api=api):self.no_bulk(api)

    def test_freeze_drift_refuses_before_any_capture_hash_or_scan(self):
        self.f['context'].freeze_observer=lambda *a:{'binding':self.cp['binding'],'observed':{'start':self.cp['now'],'end':self.cp['now']},'provenance_digest':'f'*64}
        for api in ('capture','seal'):
            with self.subTest(api=api):self.no_bulk(api)

    def test_wrong_constructor_binding_refuses_before_any_capture_hash_or_scan(self):
        self.f['context'].binding['packet']['canonical_path']=str(self.root/'untrusted-packet')
        for api in ('capture','seal'):
            with self.subTest(api=api):self.no_bulk(api)

    def test_changed_pinned_tool_refuses_before_any_capture_hash_or_scan(self):
        self.git.tool_sha256='f'*64;self.f['backends']['age-native-v1'].tool_sha256='f'*64
        for api in ('capture','seal'):
            with self.subTest(api=api):self.no_bulk(api)

    def test_admission_consumes_the_same_total_deadline_as_bulk_verification(self):
        clock=time.monotonic;offset=[0.];reader=self.f['context'].current_reader
        def slow_reader():
            value=reader();offset[0]+=self.cp['budgets']['deadline_seconds']+1;return value
        self.f['context'].current_reader=slow_reader
        for api in ('capture','seal'):
            with self.subTest(api=api),patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]):self.no_bulk(api)

    def test_total_deadline_starts_before_admission_and_does_not_reset(self):
        import trasporto.layers as layers
        real=layers._capture_source
        for api in ('capture','seal'):
            with self.subTest(api=api):
                output=self.root/('deadline-'+api);observed=[]
                def expired(*a,**kw):
                    observed.append(kw.get('deadline'));raise SafeError('budget-exceeded')
                with patch.object(layers,'_capture_source',side_effect=expired):
                    with self.assertRaisesRegex(SafeError,'budget-exceeded'):self.call(api,output)
                self.assertIsInstance(observed[0],float,'outer finite deadline was not passed to full capture verification')
                self.assertFalse(output.exists())

    @staticmethod
    def fake_seal(source,destination,**kw):
        Path(destination).write_bytes(b'unit-cipher:'+Path(source).read_bytes());Path(destination).chmod(0o600)
        return {'schema':1,'algorithm':'age-1.3.2-X25519','operation':kw['operation'],'generation':kw['generation'],'plan_digest':kw['plan_digest'],'plaintext':transport._metadata(source,10**7),'ciphertext':transport._metadata(destination,10**7)}

    def publication(self,api,phase):
        import trasporto.quarantine as q
        output=self.root/(api+'-'+phase);sync=q._directory_sync;real_json=__import__('trasporto.layers',fromlist=['read_json']).read_json
        def fault(path):
            if phase=='before' and Path(path).name.startswith('.trasporto-'):raise SafeError('prepublication-refusal')
            if phase=='after' and Path(path)==output.parent and output.exists():raise OSError('postrename fsync')
            return sync(path)
        def read(path,*a,**kw):
            if phase=='receipt' and output.exists():raise ValueError('postrename result construction')
            return real_json(path,*a,**kw)
        with patch.object(q,'_directory_sync',side_effect=fault),patch('trasporto.transport.seal_file',side_effect=self.fake_seal),patch('trasporto.layers.read_json',side_effect=read):
            with self.assertRaises(Exception) as caught:self.call(api,output)
        self.assertIsInstance(caught.exception,SafeError)
        self.assertEqual(str(caught.exception),'prepublication-refusal' if phase=='before' else 'publication-unknown')
        self.assertEqual(output.exists(),phase!='before')
        self.assertFalse(list(self.root.glob('.trasporto-git-capture-*')))
        self.assertFalse(list(self.root.glob('.trasporto-seal-*')))

    def test_capture_parent_fsync_after_rename_is_publication_unknown(self):self.publication('capture','after')
    def test_seal_parent_fsync_after_rename_is_publication_unknown(self):self.publication('seal','after')
    def test_seal_result_failure_after_rename_is_publication_unknown(self):self.publication('seal','receipt')
    def test_prepublication_refusal_preserves_error_and_cleans_only_owned(self):
        for api in ('capture','seal'):
            with self.subTest(api=api):self.publication(api,'before')
        # A pure S04 verifier's refusal must survive its deadline supervisor,
        # rather than becoming a generic command error or a success result.
        self.capture['trusted_sha256']='f'*64
        for api in ('capture','seal'):
            output=self.root/('invalid-capture-'+api)
            with self.subTest(api=api),self.assertRaisesRegex(SafeError,'^binding-mismatch$'):self.call(api,output)
            self.assertFalse(output.exists())


class RetainedProcessIdentity(unittest.TestCase):
    def spawn(self,body):
        child=subprocess.Popen([sys.executable,'-I','-B','-c',body],start_new_session=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'PATH':os.defpath})
        def cleanup():
            if child.returncode is None:
                # Test owns its direct child and never signals a foreign group.
                child.kill();child.wait(timeout=3)
            child.stdout.close()
        self.addCleanup(cleanup);return child

    def retain(self,child):
        cls=getattr(transport,'_RetainedChild',None)
        self.assertTrue(callable(cls),'missing kernel-retained child ownership equivalent')
        return cls(child)

    def test_reaped_child_never_receives_destructive_group_signal(self):
        child=self.spawn('pass');child.wait(timeout=3);signals=[]
        def record(pid,sig):
            if sig:signals.append((pid,sig))
            raise ProcessLookupError()
        with patch.object(os,'killpg',side_effect=record):transport._stop_owned_process(child)
        self.assertEqual(signals,[],'destructive signal used a reaped/reusable numeric PID');self.assertTrue(child.stdout.closed)

    def test_kernel_retention_observes_exit_without_reaping(self):
        child=self.spawn('pass');owner=self.retain(child);end=time.monotonic()+3
        while owner.status() is None and time.monotonic()<end:time.sleep(.001)
        self.assertEqual(owner.status(),0);self.assertIsNone(child.returncode)
        self.assertEqual(os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT).si_pid,child.pid)
        transport._stop_owned_process(child,ownership=owner);self.assertEqual(child.returncode,0)

    def test_live_owned_child_can_be_stopped_and_reaped(self):
        child=self.spawn('import time;time.sleep(10)');owner=self.retain(child)
        transport._stop_owned_process(child,ownership=owner)
        self.assertIsNotNone(child.returncode);self.assertTrue(child.stdout.closed)

    def test_reaped_retained_identity_refuses_without_destructive_signal(self):
        child=self.spawn('pass');owner=self.retain(child);child.wait(timeout=3);calls=[]
        with patch.object(os,'killpg',side_effect=lambda pid,sig:calls.append((pid,sig))):
            with self.assertRaisesRegex(SafeError,'cleanup-unknown'):transport._stop_owned_process(child,ownership=owner)
        self.assertEqual([v for v in calls if v[1]],[])

    def test_identity_mismatch_or_unknown_waitability_never_signals(self):
        for kind in ('pid-reuse','unknown'):
            child=self.spawn('import time;time.sleep(10)');owner=self.retain(child);calls=[]
            with self.subTest(kind=kind),patch.object(os,'waitid',side_effect=ChildProcessError('already reaped/reused') if kind=='pid-reuse' else PermissionError('unknown')),patch.object(os,'killpg',side_effect=lambda pid,sig:calls.append((pid,sig))):
                with self.assertRaisesRegex(SafeError,'cleanup-unknown'):transport._stop_owned_process(child,ownership=owner)
            self.assertEqual([v for v in calls if v[1]],[])

    def test_denied_owned_group_still_bounds_direct_child_reap_and_closes_pipe(self):
        child=self.spawn('import time;time.sleep(10)');owner=self.retain(child)
        with patch.object(os,'killpg',side_effect=PermissionError('denied')):
            with self.assertRaisesRegex(SafeError,'cleanup-unknown'):transport._stop_owned_process(child,ownership=owner)
        self.assertIsNotNone(child.returncode);self.assertTrue(child.stdout.closed)

    def test_unsupported_retention_capability_refuses(self):
        child=self.spawn('import time;time.sleep(10)');cls=getattr(transport,'_RetainedChild',None)
        self.assertTrue(callable(cls),'missing retained child capability')
        with patch.object(os,'waitid',None):
            with self.assertRaisesRegex(SafeError,'capability-unaccepted'):cls(child)

    def test_both_executors_keep_identity_until_cleanup_including_descendant_pipe(self):
        from capture_fixtures import inputs
        for kind in ('age','native'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();_,_,_,cp=inputs(root);b=cp['budgets'];b['deadline_seconds']=1
                script=root/'child.py';script.write_text('import subprocess,sys\nsubprocess.Popen([sys.executable,"-I","-B","-c","import time;time.sleep(10)"])\n')
                seen=[];real=transport._stop_owned_process
                def cleanup(child,**kw):
                    seen.append((child.returncode,kw.get('ownership')));return real(child,**kw)
                with patch.object(transport,'_stop_owned_process',side_effect=cleanup),patch.object(capture_backends,'_stop_owned_process',side_effect=cleanup):
                    with self.assertRaises(SafeError):
                        if kind=='age':transport._run([sys.executable,str(script)],root/'out',timeout=.4,max_bytes=10000,cwd=root)
                        else:capture_backends.run_bounded([sys.executable,str(script)],root/'out',environment={'PATH':os.defpath},cwd=root,budgets=b,scratch_root=root)
                self.assertEqual(len(seen),1);self.assertIsNone(seen[0][0],'executor reaped leader before group cleanup');self.assertIsNotNone(seen[0][1])
