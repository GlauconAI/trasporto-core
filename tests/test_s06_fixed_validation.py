"""Fixed complete verifier boundaries, real children and observation ordering."""
import copy
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from trasporto import s06_validation as fixed, materialize, restore, capture_backends
from trasporto.integrity import SafeError, digest
from s06_fixtures import materialization_fixture, materialization_controls, materialization_backend


class FixedValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The fixture is read-only in this class. Each protocol still receives
        # a fresh workspace/child; trusted readers are restored after each case.
        cls.root = Path(tempfile.mkdtemp(prefix='s6-fixed-'))
        cls.root.chmod(0o700)
        cls.f = materialization_fixture(cls.root, root_count=1, external_links=True)
        cls.c = materialization_controls(cls.f)

    def setUp(self):
        readers={k:getattr(self.f.context,k) for k in ('current_reader','freeze_observer','clock')}
        self.addCleanup(lambda:[setattr(self.f.context,k,v) for k,v in readers.items()])
        self.threads, self.children = [], []
        real_start, real_popen = threading.Thread.start, subprocess.Popen
        def start(thread):
            if thread.name == 'trasporto-s06-current-watchdog': self.threads.append(thread)
            return real_start(thread)
        def popen(argv, *a, **kw):
            child = real_popen(argv, *a, **kw)
            if '-I' in argv and '-B' in argv: self.children.append(child)
            return child
        self.patches = [patch.object(threading.Thread, 'start', start), patch.object(subprocess, 'Popen', side_effect=popen)]
        for p in self.patches: p.start()
        self.addCleanup(self.collected)

    def collected(self):
        for p in reversed(self.patches): p.stop()
        self.assertTrue(all(not t.is_alive() for t in self.threads), 'unjoined foreground watchdog')
        self.assertTrue(all(p.returncode is not None for p in self.children), 'unreaped owned child')

    def proof(self, *, materialization=False, seconds=10):
        return fixed._CurrentSnapshot.open(self.f.context, self.f.context.binding, 'test-current', self.f.capture_policy, deadline=time.monotonic()+seconds, budgets=self.f.materialization_policy['budgets'], restore_budget=self.f.restore_plan['inputs']['policy']['budgets'], materialization=materialization)

    def test_complete_materialization_stages_match_original_validators(self):
        with self.proof(materialization=True) as p:
            p.await_guard(); p.guard(self.f.restored['expected_guard'])
            p.await_identity(); p.identity_observation(self.f.restored['expected_guard']['identity'])
            p.await_writers(); p.writers({'records':self.c.evidence['zero_writer_evidence']['records'], 'requirements':self.c.requirements, 'binding':self.c.writer_raw['binding'], 'now':self.f.context.clock()})
        self.assertEqual(len(self.threads), 1)
        self.assertEqual(len(self.children), 1)

    def test_full_backend_currentness_source_online_target_zero(self):
        b=materialization_backend(self.f,self.c)
        b.material_plan=copy.deepcopy(self.c.plan); b.supplied_evidence=copy.deepcopy(self.c.evidence)
        b.budgets=copy.deepcopy(self.f.materialization_policy['budgets']); b.deadline=time.monotonic()+30
        b._current()
        self.assertEqual(self.c.writer_raw['source_classes']['process'],1)
        self.assertFalse(b.journal_root.exists())
        self.assertEqual(len(self.children),1,'one finite lifetime must preserve both fresh checks')

    def backend(self):
        b=materialization_backend(self.f,self.c)
        b.material_plan=copy.deepcopy(self.c.plan);b.supplied_evidence=copy.deepcopy(self.c.evidence)
        b.budgets=copy.deepcopy(self.f.materialization_policy['budgets']);b.deadline=time.monotonic()+30
        return b

    def test_followup_reauthenticates_fresh_registry_before_environment_freeze(self):
        b=self.backend();real=self.f.context.current_reader;freeze=self.f.context.freeze_observer;events=[]
        def current():
            events.append('current')
            value=real()
            return {**value,'registry':{}} if events.count('current')==3 else value
        def observe(binding,phase):events.append(phase);return freeze(binding,phase)
        self.f.context.current_reader=current;self.f.context.freeze_observer=observe
        with self.assertRaises(SafeError):b._current()
        self.assertEqual(events,['current','materialization-current','current','current'])
        self.assertEqual(len(self.children),1)

    def test_followup_reader_error_reaps_shared_child_before_environment_reader(self):
        b=self.backend();real=self.f.context.current_reader;calls=[]
        def current():
            calls.append('current')
            if len(calls)==3:raise SafeError('fresh-reader-refused')
            return real()
        self.f.context.current_reader=current
        with self.assertRaises(SafeError):b._current()
        self.assertEqual(len(calls),3);self.assertEqual(b.env_probe.calls,0);self.assertEqual(len(self.children),1)

    def test_followup_expiring_reader_starts_no_later_observation(self):
        b=self.backend();b.deadline=time.monotonic()+1;real=self.f.context.current_reader;freeze=self.f.context.freeze_observer;calls=[]
        def current():
            calls.append('current');value=real()
            if calls.count('current')==3:time.sleep(1.1)
            return value
        def observe(binding,phase):calls.append(phase);return freeze(binding,phase)
        self.f.context.current_reader=current;self.f.context.freeze_observer=observe
        with self.assertRaises(SafeError):b._current()
        self.assertEqual(calls,['current','materialization-current','current','current'])
        self.assertEqual(b.env_probe.calls,0);self.assertEqual(len(self.children),1)

    def test_distinct_environment_context_uses_its_own_fresh_anchors_readers(self):
        b=self.backend();context=copy.copy(self.f.context);real=context.current_reader;calls=[]
        def current():calls.append('environment-current');return real()
        context.current_reader=current;b.env_probe.capture=context
        b._current()
        self.assertEqual(calls,['environment-current']);self.assertEqual(len(self.children),2)

    def test_distinct_environment_context_malformed_refuses_not_materialization_snapshot(self):
        b=self.backend();context=copy.copy(self.f.context);calls=[]
        context.current_reader=lambda:{'registry':{},'checkpoint':{}};context.freeze_observer=lambda *a:calls.append('freeze')
        b.env_probe.capture=context
        with self.assertRaises(SafeError):b._current()
        self.assertEqual(calls,[]);self.assertEqual(b.env_probe.calls,0);self.assertEqual(len(self.children),2)

    def test_tick_pair_preserves_two_fresh_rounds_and_fault_order(self):
        b=self.backend();real=self.f.context.current_reader;freeze=self.f.context.freeze_observer;events=[]
        def current():events.append('current');return real()
        def observed(binding,phase):events.append(phase);return freeze(binding,phase)
        self.f.context.current_reader=current;self.f.context.freeze_observer=observed
        b.fault=lambda root,phase:events.append('fault')
        b.tick('pair-positive')
        self.assertEqual(events,['current','materialization-current','current','current','environment-probe','fault','current','materialization-current','current','current','environment-probe'])
        self.assertEqual(len(self.children),1)

    def test_tick_pair_fault_exception_aborts_waiting_second_round(self):
        b=self.backend();events=[]
        def fault(*a):events.append('fault');raise SafeError('fault-refused')
        b.fault=fault
        with self.assertRaises(SafeError):b.tick('pair-fault')
        self.assertEqual(events,['fault']);self.assertEqual(b.env_probe.calls,1);self.assertEqual(len(self.children),1)

    def test_tick_pair_fresh_second_registry_drift_refuses_before_freeze(self):
        b=self.backend();freeze=self.f.context.freeze_observer;events=[]
        def fault(*a):self.f.context.current_reader=lambda:{'checkpoint':{},'registry':{}}
        def observe(binding,phase):events.append(phase);return freeze(binding,phase)
        self.f.context.freeze_observer=observe;b.fault=fault
        with self.assertRaises(SafeError):b.tick('pair-drift')
        self.assertEqual(events,['materialization-current','environment-probe']);self.assertEqual(b.env_probe.calls,1);self.assertEqual(len(self.children),1)

    def test_tick_pair_second_guard_malformed_refuses_before_identity(self):
        b=self.backend();identity=b.target_identity_reader;calls=[]
        def observed():calls.append('identity');return identity()
        b.target_identity_reader=observed;b.fault=lambda *a:setattr(b,'guard_reader',lambda:{})
        with self.assertRaises(SafeError):b.tick('pair-guard-drift')
        self.assertEqual(calls,['identity']);self.assertEqual(len(self.children),1)

    def test_tick_pair_replayed_round_identity_refuses(self):
        b=self.backend();real=fixed._CurrentSnapshot.__exit__
        def exit(p,*a):
            result=real(p,*a)
            if p.pair is not None and len(p.pair.rounds)==1:p.pair.nonce='0'*32
            return result
        with patch.object(fixed._CurrentSnapshot,'__exit__',exit),self.assertRaises(SafeError):b.tick('pair-replay')
        self.assertEqual(b.env_probe.calls,1);self.assertEqual(len(self.children),1)

    def test_tick_pair_work_accounting_is_cumulative_not_per_round(self):
        b=self.backend();real=fixed._CurrentPair.__exit__;totals=[]
        def exit(p,*a):
            try:return real(p,*a)
            finally:totals.append(p.items)
        with patch.object(fixed._CurrentPair,'__exit__',exit):b.tick('pair-count')
        self.assertGreater(totals[0],1)
        b=self.backend();b.budgets['max_items']=totals[0]-1
        with self.assertRaises(SafeError):b.tick('pair-count-short')
        self.assertFalse(b.journal_root.exists())

    def protocol_file(self,data):
        p=self.root/('protocol-'+self._testMethodName);p.write_bytes(data);p.chmod(0o600);return p

    def test_protocol_regular_reads_are_nofollow_nonblocking_and_preserve_json_checks(self):
        p=self.protocol_file(b'{"value":1}');real=os.open;flags=[]
        def opened(path,mode,*a,**kw):flags.append(mode);return real(path,mode,*a,**kw)
        with patch.object(os,'open',side_effect=opened):self.assertEqual(fixed._protocol_json(p),{'value':1})
        self.assertTrue(flags and all(f&os.O_NOFOLLOW and f&os.O_NONBLOCK for f in flags))
        for data in (b'{"x":1,"x":2}',b'{"x":NaN}'):
            p.write_bytes(data)
            with self.assertRaises(SafeError):fixed._protocol_json(p)
        with self.assertRaises(SafeError):fixed._protocol_json(p,max_bytes=1)

    def test_protocol_fifo_is_rejected_before_open(self):
        p=self.root/('fifo-'+self._testMethodName);os.mkfifo(p,0o600)
        with patch.object(os,'open',side_effect=AssertionError('FIFO opened')),self.assertRaises(SafeError):fixed._protocol_json(p)
        self.assertTrue(p.is_fifo())

    def test_protocol_replacement_after_open_is_not_promoted(self):
        p=self.protocol_file(b'{"value":1}');real=os.open;old=p.with_suffix('.retained')
        def opened(path,flags,*a,**kw):
            fd=real(path,flags,*a,**kw);p.rename(old);p.write_bytes(b'{"value":1}');p.chmod(0o600);return fd
        with patch.object(os,'open',side_effect=opened),self.assertRaises(SafeError):fixed._protocol_json(p)
        self.assertEqual(old.read_bytes(),p.read_bytes())

    def test_idle_same_inode_same_size_tamper_is_caught_before_next_reader(self):
        real_spawn=subprocess.Popen;real_nodes=fixed._CurrentSnapshot._known_nodes;mutated=[]
        def spawn(argv,*a,**kw):
            if len(argv)>4 and '_materialization_snapshot_worker' in argv[4]:
                code="import os,time\n_real=os.open\ndef _open(path,*a,**kw):\n if str(path).endswith('guard.need'):time.sleep(.08)\n return _real(path,*a,**kw)\nos.open=_open\n"
                argv=list(argv);argv[4]=argv[4].replace(';from trasporto',';exec('+repr(code)+');from trasporto',1)
            return real_spawn(argv,*a,**kw)
        def nodes(p,**kw):
            if not kw.get('full',True) and not mutated and (p.root/'freeze.ok').exists() and 'freeze.ok' in p.sealed and not (p.root/'guard.need').exists():
                file=p.root/'freeze.ok';info=file.stat();value=file.read_bytes();file.write_bytes(value.replace(b'"value":',b'"Value":',1));self.assertEqual((info.st_ino,info.st_size),(file.stat().st_ino,file.stat().st_size));mutated.append(True)
            return real_nodes(p,**kw)
        with patch.object(subprocess,'Popen',side_effect=spawn),patch.object(fixed._CurrentSnapshot,'_known_nodes',nodes),self.assertRaises(SafeError),self.proof(materialization=True) as proof:
            proof.await_guard();self.fail('tampered sealed vector accepted')
        self.assertEqual(mutated,[True])

    def directory(self):
        root=self.root/('directory-'+self._testMethodName);root.mkdir(mode=0o700);return root

    def test_pinned_directory_replacement_refuses_before_acceptance(self):
        from trasporto.transport import OwnedTree
        root=self.directory();old=root.with_suffix('.retained')
        with self.assertRaises(SafeError),fixed._protocol_directory(root,OwnedTree.identity(root),time.monotonic()+5):
            root.rename(old);root.mkdir(mode=0o700)
        self.assertTrue(root.exists());self.assertTrue(old.exists())

    def test_pinned_directory_ancestor_alias_refuses_before_acceptance(self):
        from trasporto.transport import OwnedTree
        parent=self.directory();root=parent/'workspace';root.mkdir(mode=0o700);old=parent.with_suffix('.retained')
        with self.assertRaises(SafeError),fixed._protocol_directory(root,OwnedTree.identity(root),time.monotonic()+5):
            parent.rename(old);parent.symlink_to(old,target_is_directory=True)
        self.assertTrue(parent.is_symlink());self.assertTrue(old.exists())

    def test_pinned_directory_unknown_or_escaped_leaf_refuses_before_open(self):
        from trasporto.transport import OwnedTree
        root=self.directory()
        with fixed._protocol_directory(root,OwnedTree.identity(root),time.monotonic()+5) as directory:
            for path in (root/'unknown',root/'../request.json'):
                with patch.object(os,'open',side_effect=AssertionError('unknown leaf opened')),self.assertRaises(SafeError):fixed._protocol_bytes(path,1024,_directory=directory)

    def test_fixed_workers_receive_same_absolute_deadline_before_request_parse(self):
        b=self.backend();b._current();b.tick('absolute-entry')
        d=time.monotonic()+10
        self.assertEqual(restore.verify_restore_plan(self.f.restore_plan,trusted_digest=digest(self.f.restore_plan),_deadline=d,_supervisor_budgets=self.f.materialization_policy['budgets'],_capture_policy=self.f.capture_policy,_guard_inputs=self.f.restored['expected_guard']),self.f.restore_plan)
        self.assertEqual(len(self.children),3)
        for child,expected in zip(self.children,(b.deadline,b.deadline,d)):
            self.assertEqual(float(child.args[-1]),expected)
            self.assertIn('float(sys.argv[3])',child.args[4])

    def test_complete_frames_refuse_partial_multiple_trailing_and_oversized_bytes(self):
        p=self.protocol_file(b'{"value":')
        with self.assertRaises(fixed._IncompleteFrame):fixed._frame_json(p,1024,time.monotonic()+5)
        for data in (b'{"value":1}\n{}\n',b'{"value":1} \n',b'{"value":NaN}\n',b'{"value":1,"value":2}\n'):
            p.write_bytes(data)
            with self.assertRaises(SafeError):fixed._frame_json(p,1024,time.monotonic()+5)
        p.write_bytes(b'{"value":1}\n')
        with self.assertRaises(SafeError):fixed._frame_json(p,1,time.monotonic()+5)
        self.assertEqual(fixed._frame_json(p,1024,time.monotonic()+5)[0],{'value':1})

    def test_partial_child_frame_never_calls_freeze_reader_and_is_reaped(self):
        real=subprocess.Popen;calls=[];self.f.context.freeze_observer=lambda *a:calls.append('freeze')
        def spawn(argv,*a,**kw):
            if len(argv)>4 and '_capture_snapshot_worker' in argv[4]:
                code="import os\nfrom trasporto import s06_validation as _fixed\n_real=_fixed.exclusive_json\ndef _write(path,*a,**kw):\n if str(path).endswith('freeze.need'):\n  fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.write(fd,b'{'+bytes([34])+b'schema'+bytes([34])+b':');os.close(fd);return\n return _real(path,*a,**kw)\n_fixed.exclusive_json=_write\n"
                argv=list(argv);argv[4]=argv[4].replace(';from trasporto',';exec('+repr(code)+');from trasporto',1)
            return real(argv,*a,**kw)
        with patch.object(subprocess,'Popen',side_effect=spawn),self.assertRaises(SafeError),self.proof(seconds=.7):self.fail('partial accepted')
        self.assertEqual(calls,[]);self.assertEqual(len(self.children),1)
        root=Path(self.children[0].args[-2]).parent
        self.assertTrue((root/'freeze.need').exists());self.assertFalse((root/'freeze.need').read_bytes().endswith(b'\n'))

    def test_tamper_after_await_before_reply_is_rejected_by_fresh_integrity_guard(self):
        with self.assertRaises(SafeError),self.proof(materialization=True) as p:
            p.await_guard();file=p.root/'guard.need';data=file.read_bytes();file.write_bytes(data.replace(b'"kind":"need"',b'"kind":"Need"',1))
            p.guard(self.f.restored['expected_guard']);self.fail('tamper after await accepted')

    def test_tamper_during_trusted_reader_starts_no_identity_or_environment_reader(self):
        b=self.backend();real_await=fixed._CurrentSnapshot.await_guard;reader=b.guard_reader;proofs=[];identities=[]
        def awaited(p):value=real_await(p);proofs.append(p);return value
        def guard():
            value=reader();file=proofs[-1].root/'guard.need';data=file.read_bytes();file.write_bytes(data.replace(b'"kind":"need"',b'"kind":"Need"',1));return value
        b.guard_reader=guard;b.target_identity_reader=lambda:identities.append('identity')
        with patch.object(fixed._CurrentSnapshot,'await_guard',awaited),self.assertRaises(SafeError):b._current()
        self.assertEqual(identities,[]);self.assertEqual(b.env_probe.calls,0)

    def test_frame_replacement_since_vector_scan_refuses_before_content_open(self):
        from trasporto.transport import OwnedTree
        p=self.protocol_file(b'{"value":1}\n');expected=OwnedTree.identity(p);p.rename(p.with_suffix('.retained'));p.write_bytes(b'{"value":1}\n');p.chmod(0o600)
        with patch.object(os,'open',side_effect=AssertionError('replaced leaf opened')),self.assertRaises(SafeError):fixed._frame_json(p,1024,time.monotonic()+5,_expected_identity=expected)

    def test_registry_malformed_refuses_before_freeze_reader(self):
        real=self.f.context.current_reader; calls=[]
        self.f.context.current_reader=lambda:{**real(),'registry':{}}
        self.f.context.freeze_observer=lambda *a:calls.append('freeze')
        with self.assertRaises(SafeError),self.proof(): pass
        self.assertEqual(calls,[])

    def test_checkpoint_drift_refuses_before_freeze_reader(self):
        real=self.f.context.current_reader; calls=[]
        self.f.context.current_reader=lambda:{**real(),'checkpoint':{}}
        self.f.context.freeze_observer=lambda *a:calls.append('freeze')
        with self.assertRaises(SafeError),self.proof(): pass
        self.assertEqual(calls,[])

    def test_freeze_reader_error_reaps_without_later_stages(self):
        calls=[]
        def reader(*a): calls.append('freeze'); raise SafeError('trusted-reader-refused')
        self.f.context.freeze_observer=reader
        with self.assertRaises(SafeError),self.proof(materialization=True): self.fail('must refuse')
        self.assertEqual(calls,['freeze'])

    def test_expiring_reader_starts_no_later_stage_or_child(self):
        real=self.f.context.current_reader; calls=[]
        def reader():
            value=real();calls.append('current');time.sleep(.25);return value
        self.f.context.current_reader=reader
        with self.assertRaisesRegex(SafeError,'budget-exceeded'),self.proof(seconds=.15): self.fail('must refuse')
        self.assertEqual(calls,['current']);self.assertEqual(self.children,[])

    def test_invalid_guard_prevents_identity_request(self):
        with self.assertRaises(SafeError),self.proof(materialization=True) as p:
            p.await_guard();p.guard({})
            self.fail('invalid guard accepted')

    def test_invalid_identity_prevents_writers_request(self):
        with self.assertRaises(SafeError),self.proof(materialization=True) as p:
            p.await_guard();p.guard(self.f.restored['expected_guard'])
            p.await_identity();p.identity_observation({})
            self.fail('invalid identity accepted')

    def test_invalid_writer_evidence_full_algorithm_refuses(self):
        with self.assertRaises(SafeError),self.proof(materialization=True) as p:
            p.await_guard();p.guard(self.f.restored['expected_guard'])
            p.await_identity();p.identity_observation(self.f.restored['expected_guard']['identity'])
            p.await_writers();p.writers({'records':[], 'requirements':self.c.requirements, 'binding':self.c.writer_raw['binding'], 'now':self.f.context.clock()})
            self.fail('missing full evidence accepted')

    def test_parent_out_of_order_stage_refuses_and_reaps(self):
        with self.assertRaises(SafeError),self.proof(materialization=True) as p:p.await_writers()

    def corrupt(self,kind):
        real=fixed._CurrentSnapshot._respond
        def respond(p,stage,value):
            real(p,stage,value)
            if kind=='unknown':(p.tree.root/'unknown').write_bytes(b'retain')
            elif kind=='symlink':(p.tree.root/'guard.need').symlink_to(p.tree.root/'request.json')
            elif kind=='hardlink':os.link(p.tree.root/'request.json',p.tree.root/'guard.need')
            elif kind=='oversize':(p.tree.root/'freeze.reply').write_bytes(b'x'*(p.budgets['max_command_bytes']+1))
            elif kind=='replay':(p.tree.root/'freeze.need').write_bytes(b'{}')
            elif kind=='phase':
                from trasporto.integrity import read_json,canonical
                file=p.tree.root/'freeze.reply';v=read_json(file);v['phase']='another-operation';file.write_bytes(canonical(v)+b'\n')
        with patch.object(fixed._CurrentSnapshot,'_respond',respond),self.assertRaises(SafeError),self.proof(materialization=True):pass

    def test_unknown_protocol_entry_retained(self):self.corrupt('unknown')
    def test_protocol_symlink_refuses(self):self.corrupt('symlink')
    def test_protocol_completed_message_replay_refuses(self):self.corrupt('replay')
    def test_protocol_wrong_phase_refuses(self):self.corrupt('phase')
    def test_protocol_hardlink_refuses(self):self.corrupt('hardlink')
    def test_protocol_message_aggregate_limit_refuses(self):self.corrupt('oversize')

    def test_actual_current_supervisor_receives_stricter_source_and_target_caps(self):
        real=capture_backends.run_bounded;seen=[]
        def run(*a,**kw):seen.append(copy.deepcopy(kw['budgets']));return real(*a,**kw)
        for target,source in ((32*1024**2,64*1024**2),(64*1024**2,32*1024**2)):
            b=copy.deepcopy(self.f.materialization_policy['budgets']);p=copy.deepcopy(self.f.capture_policy)
            b['max_memory_bytes']=target;p['budgets']['max_memory_bytes']=source
            with patch.object(capture_backends,'run_bounded',side_effect=run):
                with fixed._CurrentSnapshot.open(self.f.context,self.f.context.binding,'actual-caps',p,deadline=time.monotonic()+10,budgets=b):pass
            self.assertEqual(seen[-1]['max_memory_bytes'],min(target,source))
        self.assertEqual(len(seen),2)

    def test_caps_stricter_target_and_source_never_widen(self):
        selected=copy.deepcopy(self.f.materialization_policy['budgets']);source=copy.deepcopy(self.f.capture_policy)
        for target_value,source_value in ((32*1024**2,64*1024**2),(64*1024**2,32*1024**2)):
            selected['max_memory_bytes']=target_value;source['budgets']['max_memory_bytes']=source_value
            cap=fixed._caps(selected,deadline=time.monotonic()+10,capture_policy=source,restore_budget=self.f.restore_plan['inputs']['policy']['budgets'])
            self.assertEqual(cap['max_memory_bytes'],min(target_value,source_value))
            for key,local in (('max_scratch_bytes','max_scratch_bytes'),('max_entries','max_items'),('max_depth','max_depth'),('max_artifact_bytes','max_output_bytes'),('max_command_bytes','max_log_bytes'),('max_source_bytes','max_total_input_bytes')):
                self.assertLessEqual(cap[key],selected[local]);self.assertLessEqual(cap[key],source['budgets'][key])

    def test_invalid_caps_refuse_before_workspace_or_child(self):
        for v in (True,0,None):
            selected=copy.deepcopy(self.f.materialization_policy['budgets']);selected['total_seconds']=v
            with self.subTest(v=v),patch.object(tempfile,'mkdtemp',side_effect=AssertionError('workspace before validation')),self.assertRaises(SafeError):
                fixed._CurrentSnapshot.open(self.f.context,self.f.context.binding,'invalid',self.f.capture_policy,deadline=time.monotonic()+10,budgets=selected)
        self.assertEqual(self.children,[])

    def test_fractional_absolute_supervisor_deadline_does_not_round_outward(self):
        from trasporto.transport import OwnedTree
        tree=OwnedTree(self.root);budgets=copy.deepcopy(self.f.capture_policy['budgets']);started=time.monotonic()
        with self.assertRaises(SafeError):
            capture_backends.run_bounded([os.path.realpath(__import__('sys').executable),'-I','-B','-c','import time;time.sleep(4)'],tree.root/'stdout',environment={'PATH':os.defpath},cwd=tree.root,budgets=budgets,scratch_root=tree.root,owned_ledger=tree,deadline=started+.3)
        self.assertLess(time.monotonic()-started,1.5)
        self.assertEqual(len(self.children),1)

    def child_bulk_expiry(self, current):
        """Test-only Popen instrumentation; production argv has no hook input.

        The child runs the original full algorithm, computes the real first
        hash, records it, then blocks. The watchdog must reap it before a next
        hash. Parent monkeypatches are explicitly not used to observe children.
        """
        events=self.root/('child-real-hashes-'+self._testMethodName);real=subprocess.Popen
        stderr=self.root/('child-stderr-'+self._testMethodName);stream=stderr.open('xb');self.addCleanup(stream.close)
        # Existing setUp instrumentation wraps this real constructor as well.
        def spawn(argv,*args,**kwargs):
            marker='_capture_snapshot_worker' if current else '_verify_raw_restore_worker'
            if len(argv)>4 and marker in argv[4]:
                target='authority.verify_registry' if current else 'restore.verify_restore_plan'
                module='authority' if current else 'restore'
                injected=("import hashlib,time,os\nfrom trasporto import "+module+"\n"
                    "_real_hash=hashlib.sha256\n_active=False\n"
                    "def _hash(*a,**kw):\n r=_real_hash(*a,**kw)\n if _active:\n  fd=os.open("+repr(str(events))+",os.O_CREAT|os.O_APPEND|os.O_WRONLY,0o600);os.write(fd,b'real-hash\\n');os.close(fd);time.sleep(2)\n return r\n"
                    "hashlib.sha256=_hash\n_original="+target+"\n"
                    "def _verify(*a,**kw):\n global _active\n _active=True\n return _original(*a,**kw)\n"+target+"=_verify\n")
                argv=list(argv);argv[4]=argv[4].replace(';from trasporto',';exec('+repr(injected)+');from trasporto',1);kwargs['stderr']=stream
            return real(argv,*args,**kwargs)
        started=time.monotonic()
        with patch.object(subprocess,'Popen',side_effect=spawn),self.assertRaises(SafeError):
            if current:
                with self.proof(seconds=.8):self.fail('expired child accepted')
            else:
                restore.verify_restore_plan(self.f.restore_plan,trusted_digest=digest(self.f.restore_plan),_deadline=started+.8,_supervisor_budgets=self.f.materialization_policy['budgets'],_capture_policy=self.f.capture_policy,_guard_inputs=self.f.restored['expected_guard'])
        self.assertLess(time.monotonic()-started,1.7)
        stream.flush()
        self.assertTrue(events.exists(),'real fault not reached: '+repr([p.returncode for p in self.children])+' stderr='+stderr.read_text())
        self.assertEqual(events.read_bytes().splitlines(),[b'real-hash'])
        self.assertTrue(all(p.returncode is not None for p in self.children))

    def test_real_current_registry_child_hash_expiry_is_reaped(self):self.child_bulk_expiry(True)
    def test_real_complete_raw_restore_child_hash_expiry_is_reaped(self):self.child_bulk_expiry(False)

    def test_private_serialized_reply_snapshot_does_not_bless_later_observation_mutation(self):
        # A local encoding reuse is not a freshness cache: if the original
        # trusted observation changes while the fixed worker validates its
        # private bytes, the post-child semantic join must refuse it.
        value=copy.deepcopy(self.f.restored['expected_guard'])
        real=fixed._CurrentSnapshot._respond;mutated=[]
        def respond(proof,stage,observed):
            result=real(proof,stage,observed)
            if stage=='guard':observed['unexpected-after-serialization']=True;mutated.append(stage)
            return result
        with patch.object(fixed._CurrentSnapshot,'_respond',respond):
            with self.assertRaises(SafeError):
                with self.proof(materialization=True) as proof:
                    proof.await_guard();proof.guard(value)
                    self.fail('mutated observation advanced to later trusted reader')
        self.assertEqual(mutated,['guard'])

    def test_fixed_worker_waits_for_complete_parent_reply_frame(self):
        from trasporto.transport import OwnedTree
        real=OwnedTree.write;partial=[]
        def write(tree,name,data):
            if name.endswith('freeze.reply'):
                path=tree.root/name
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                tree.register(path)
                with os.fdopen(fd,'wb') as out:
                    out.write(data[:len(data)//2]);out.flush();os.fsync(out.fileno())
                    partial.append(name);time.sleep(.04)
                    out.write(data[len(data)//2:]);out.flush();os.fsync(out.fileno())
                return path
            return real(tree,name,data)
        with patch.object(OwnedTree,'write',write):
            with self.proof() as proof:self.assertEqual(proof.result,self.f.context.freeze_observer(self.f.context.binding,'test-current'))
        self.assertEqual(len(partial),1)
