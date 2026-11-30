import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import shutil
import time
import unittest
from unittest.mock import patch
from trasporto.integrity import SafeError, canonical, digest
from authority_store_fixtures import history, checkpoint, propose, NOW, stamp

class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.base=Path(self.temp.name).resolve()
        self.parent=self.base/'allowed';self.parent.mkdir(mode=0o700)
        self.protected=self.base/'protected';self.protected.mkdir(mode=0o700)
        self.root=self.parent/'store'
    def tearDown(self):self.temp.cleanup()
    def store(self,root=None):
        self.assertIsNotNone(importlib.util.find_spec('trasporto.authority_store'),'missing explicit local store')
        from trasporto.authority_store import AuthorityStore
        return AuthorityStore(root or self.root,allowed_parent=self.parent,protected_roots=[self.protected])
    def initialized(self,phase='GENESIS'):
        store=self.store();steps=history(phase);receipt=store.initialize(steps[0],operation_token='genesis')
        head={'commit_digest':digest('unused'),'snapshot_digest':steps[0]['registry']['registry_digest']}
        head=store.read(trusted_checkpoint=checkpoint(steps[0]['registry']))['head']
        for n,p in enumerate(steps[1:],1):
            receipt=store.commit(p,expected_head=head,operation_token='event-'+str(n))
            head=store.read(trusted_checkpoint=checkpoint(p['registry']))['head']
        return store,steps,head,receipt

    def test_current_read_is_local_and_preserves_anchored_read(self):
        store,steps,_,_=self.initialized('PERMIT_ISSUED')
        self.assertTrue(callable(getattr(store,'read_current',None)), 'missing local current read')
        current=store.read_current();expected=steps[-1]['registry']
        self.assertEqual(current['checkpoint'],checkpoint(expected))
        self.assertIs(current['current_snapshot_trusted'],False)
        anchored=store.read(trusted_checkpoint=checkpoint(expected))
        self.assertEqual({k:current[k] for k in anchored},anchored)
        with self.assertRaises(SafeError):store.read(trusted_checkpoint=dict(checkpoint(expected),head_hash='f'*64))

    def test_current_read_ignores_orphan_and_tracks_revoke(self):
        store,steps,head,_=self.initialized('PERMIT_ISSUED')
        self.assertTrue(callable(getattr(store,'read_current',None)), 'missing local current read')
        (self.root/'snapshots'/('f'*64+'.json')).write_text('invalid orphan')
        self.assertEqual(store.read_current()['registry'],steps[-1]['registry'])
        p=propose(steps[-1]['registry'],{'schema':2,'kind':'revoke','permit_digest':steps[-1]['permit']['permit_digest'],'reason':'operator'})
        store.commit(p,expected_head=head,operation_token='revoke')
        self.assertIsNone(store.read_current()['active_permit'])
        self.assertEqual(store.read_current()['checkpoint'],checkpoint(p['registry']))

    def test_current_read_uses_identical_lock_barrier_and_failure_mapping(self):
        from trasporto import authority_store as module
        import fcntl
        store,_,_,_=self.initialized()
        self.assertTrue(callable(getattr(store,'read_current',None)), 'missing local current read')
        with (self.root/'local.lock').open('rb') as lock:
            fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(module.StoreBusy):store.read_current()
        with patch.object(module.os,'fsync',side_effect=OSError('private detail')):
            with self.assertRaises(module.StoreDurabilityUnknown) as caught:store.read_current()
        self.assertEqual(caught.exception.commit_outcome,'unknown')
        (self.root/'authoritative-head').write_text('{}')
        with self.assertRaises(module.StoreBlocked):store.read_current()

    def test_constructor_fresh_explicit_initialize_and_exact_read(self):
        store=self.store();self.assertFalse(self.root.exists());p=history('GENESIS')[0]
        receipt=store.initialize(p,operation_token='genesis')
        read=store.read(trusted_checkpoint=checkpoint(p['registry']))
        self.assertEqual(read['receipt'],receipt);self.assertEqual(read['registry'],p['registry']);self.assertIsNone(read['active_permit'])
        self.assertEqual(self.root.stat().st_mode&0o777,0o700)
        for child in self.root.rglob('*'):
            self.assertEqual(child.stat().st_mode&0o777,0o700 if child.is_dir() else 0o600)
            if child.is_file():self.assertEqual(child.stat().st_nlink,1)
        with self.assertRaises(SafeError):store.initialize(p,operation_token='again')
        with self.assertRaises(SafeError):store.read(trusted_checkpoint=dict(checkpoint(p['registry']),snapshot_digest=digest('wrong')))

    def test_cas_replay_after_advance_and_token_conflict(self):
        store,steps,head,_=self.initialized();p=history('RELEASED')[1]
        first=store.commit(p,expected_head=head,operation_token='freeze')
        nexthead=store.read(trusted_checkpoint=checkpoint(p['registry']))['head']
        release=history('RELEASED')[2];store.commit(release,expected_head=nexthead,operation_token='release')
        self.assertEqual(canonical(first),canonical(store.commit(p,expected_head=head,operation_token='freeze')))
        from trasporto.authority_store import HeadConflict,TokenConflict
        with self.assertRaises(HeadConflict):store.commit(p,expected_head=head,operation_token='new-id')
        with self.assertRaises(TokenConflict):store.commit(release,expected_head=nexthead,operation_token='freeze')
        with self.assertRaises(TokenConflict):store.commit(p,expected_head=nexthead,operation_token='freeze')
        genesis=store.commit(steps[0],expected_head={'commit_digest':'0'*64,'snapshot_digest':'0'*64},operation_token='genesis')
        self.assertEqual(genesis['sequence'],1)

    def test_permit_objects_revoke_and_no_orphan_promotion(self):
        store,steps,head,_=self.initialized('VERIFYING');p=steps[-1]
        read=store.read(trusted_checkpoint=checkpoint(p['registry']));self.assertEqual(read['active_permit'],steps[3]['permit'])
        revoke=propose(p['registry'],{'schema':2,'kind':'revoke','permit_digest':read['active_permit']['permit_digest'],'reason':'operator'})
        before=copy.deepcopy(p['event']['state']);receipt=store.commit(revoke,expected_head=head,operation_token='revoke')
        after=store.read(trusted_checkpoint=checkpoint(revoke['registry']));self.assertIsNone(after['active_permit'])
        self.assertEqual(before['hosts'],after['registry']['events'][-1]['state']['hosts'])
        (self.root/'snapshots'/('f'*64+'.json')).write_text('unselected and invalid')
        self.assertEqual(after,store.read(trusted_checkpoint=checkpoint(revoke['registry'])))
        self.assertEqual(receipt,store.commit(revoke,expected_head=head,operation_token='revoke'))

    def test_malicious_paths_and_existing_roots(self):
        from_module=self.store()
        from trasporto.authority_store import AuthorityStore
        bads=[self.parent,self.base/'outside',self.protected/'child',self.parent/'..'/'escape']
        (self.parent/'alias').symlink_to(self.protected,target_is_directory=True);bads.append(self.parent/'alias'/'child')
        for root in bads:
            with self.subTest(root=root.name),self.assertRaises(SafeError):AuthorityStore(root,allowed_parent=self.parent,protected_roots=[self.protected])
        with self.assertRaises(SafeError):AuthorityStore(self.root,allowed_parent=self.parent,protected_roots=[])
        self.root.mkdir(mode=0o700)
        with self.assertRaises(SafeError):from_module.initialize(history('GENESIS')[0],operation_token='x')

    def test_regular_singlelink_modes_bounded_and_corrupt_references(self):
        store,steps,_,_=self.initialized();cp=checkpoint(steps[0]['registry']);marker=self.root/'authoritative-head'
        original=marker.read_bytes();marker.chmod(0o644)
        with self.assertRaises(SafeError):store.read(trusted_checkpoint=cp)
        marker.chmod(0o600);os.link(marker,self.base/'extra-link')
        with self.assertRaises(SafeError):store.read(trusted_checkpoint=cp)
        (self.base/'extra-link').unlink();marker.write_bytes(b'x'*4097)
        with self.assertRaises(SafeError):store.read(trusted_checkpoint=cp)
        marker.write_bytes(original);snapshot=self.root/'snapshots'/(cp['snapshot_digest']+'.json');snapshot.unlink()
        with self.assertRaises(SafeError):store.read(trusted_checkpoint=cp)

    def test_stable_nonblocking_lock_and_safe_messages(self):
        import fcntl
        store,steps,_,_=self.initialized();lock=self.root/'local.lock';ino=lock.stat().st_ino
        from trasporto.authority_store import StoreBusy
        with lock.open('rb') as fd:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(StoreBusy) as caught:store.read(trusted_checkpoint=checkpoint(steps[0]['registry']))
            self.assertNotIn(str(self.root),str(caught.exception))
            self.assertEqual(caught.exception.commit_outcome,'unknown')
        self.assertEqual(lock.stat().st_ino,ino)

    def worker(self,payload,name):
        path=self.base/(name+'.json');path.write_text(json.dumps(payload))
        return subprocess.run([sys.executable,str(Path(__file__).with_name('authority_store_worker.py')),str(path)],
                              capture_output=True,text=True,timeout=30)

    def test_every_executed_crash_boundary_returns_old_new_or_blocked(self):
        from trasporto.authority_store import AuthorityStore,StoreError
        total=0;scenario_counts={}
        for scenario,phase in [('genesis',None),('freeze','GENESIS'),('issue','RELEASED'),('renew','PERMIT_ISSUED'),
                               ('reuse','RELEASED'),('replay','PERMIT_ISSUED')]:
            if self.root.exists():shutil.rmtree(self.root)
            oldreg=None;oldreceipt=None
            if phase:
                _,steps,head,oldreceipt=self.initialized(phase);oldreg=steps[-1]['registry']
            if scenario=='genesis':p=history('GENESIS')[0]
            elif scenario=='freeze':p=history('FREEZING')[-1]
            elif scenario in ('issue','reuse','replay'):p=history('PERMIT_ISSUED')[-1]
            else:
                import datetime as dt
                p=propose(oldreg,{'schema':2,'kind':'renew','issued_at':stamp(),'expires_at':stamp(NOW+dt.timedelta(seconds=500))})
            token='step'
            if scenario=='reuse':
                from trasporto import authority_store as module
                def stop_before_marker(label):
                    if label=='before:replace:head':raise OSError('prepared but not selected')
                with patch.object(module,'_boundary',side_effect=stop_before_marker):
                    with self.assertRaises(StoreError):self.store().commit(p,expected_head=head,operation_token=token)
            if scenario=='replay':
                token='event-3';head={'commit_digest':oldreceipt['predecessor_commit_digest'],
                                      'snapshot_digest':p['predecessor']['registry_digest']}
            template=self.parent/(scenario+'-template')
            if phase:shutil.copytree(self.root,template)
            baseline=self.parent/(scenario+'-baseline')
            if phase:shutil.copytree(template,baseline)
            payload={'root':str(baseline),'parent':str(self.parent),'protected':str(self.protected),
                     'action':'commit' if phase else 'initialize','proposal':p,'token':token,'short_writes':True}
            if phase:payload['head']=head
            baseline_result=self.worker(payload,scenario+'-baseline-input');self.assertEqual(baseline_result.returncode,0,baseline_result.stderr)
            report=json.loads(baseline_result.stdout);self.assertIn('receipt',report,report)
            labels=report['labels'];self.assertIn('after:caller-ACK',labels)
            if scenario=='replay':self.assertNotIn('before:replace:head',labels)
            else:
                self.assertIn('before:replace:head',labels)
                self.assertTrue(any(labels.count(label)>1 for label in labels if label.startswith('before:write:')))
            if scenario=='reuse':self.assertIn('before:fsync:existing-object-permit',labels)
            for index,label in enumerate(labels):
                candidate=self.parent/(scenario+'-crash-'+str(index))
                if phase:shutil.copytree(template,candidate)
                crash={**payload,'root':str(candidate),'crash_at':index}
                result=self.worker(crash,scenario+'-input-'+str(index));self.assertEqual(result.returncode,91,(label,result.stderr,result.stdout))
                # Only marker-selected old/new is usable. Missing/partial/unsafe is blocked.
                selected=None
                for reg in ([oldreg] if oldreg else [])+[p['registry']]:
                    try:
                        read=AuthorityStore(candidate,allowed_parent=self.parent,protected_roots=[self.protected]).read(trusted_checkpoint=checkpoint(reg))
                    except StoreError:continue
                    self.assertIn(read['receipt'],[oldreceipt,report['receipt']]);self.assertEqual(read['registry'],reg);selected=read;break
                if selected and selected['registry']==p['registry']:
                    replay=AuthorityStore(candidate,allowed_parent=self.parent,protected_roots=[self.protected]).commit(
                        p,expected_head=head if phase else {'commit_digest':'0'*64,'snapshot_digest':'0'*64},operation_token=token)
                    self.assertEqual(replay,report['receipt'])
                total+=1
            scenario_counts[scenario]=len(labels)
        print('CRASH_BOUNDARIES',json.dumps(scenario_counts,sort_keys=True),'total='+str(total))

    def test_concurrent_distinct_tokens_one_cas_winner_and_identical_replay(self):
        store,steps,head,_=self.initialized();p=history('FREEZING')[-1]
        for same in (False,True):
            root=self.parent/('same' if same else 'different');shutil.copytree(self.root,root)
            start=self.base/('start-'+str(same));processes=[];paths=[]
            for index in range(2):
                ready=self.base/('ready-'+str(same)+'-'+str(index))
                payload={'root':str(root),'parent':str(self.parent),'protected':str(self.protected),'action':'commit',
                         'proposal':p,'head':head,'token':'shared' if same else 'token-'+str(index),
                         'barrier':{'ready':str(ready),'start':str(start)}}
                file=self.base/('concurrent-'+str(same)+'-'+str(index)+'.json');file.write_text(json.dumps(payload));paths.append(ready)
                processes.append(subprocess.Popen([sys.executable,str(Path(__file__).with_name('authority_store_worker.py')),str(file)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True))
            deadline=time.monotonic()+10
            while not all(path.exists() for path in paths):
                self.assertLess(time.monotonic(),deadline);time.sleep(.01)
            start.write_text('start');reports=[]
            for process in processes:
                out,err=process.communicate(timeout=30);self.assertEqual(process.returncode,0,err);reports.append(json.loads(out))
            successes=[r for r in reports if 'receipt' in r]
            self.assertGreaterEqual(len(successes),1)
            if not same:self.assertEqual(len(successes),1)
            for r in reports:
                if 'error' in r:self.assertIn(r['error'],('HeadConflict','StoreBusy'))
            from trasporto.authority_store import AuthorityStore,HeadConflict
            reopened=AuthorityStore(root,allowed_parent=self.parent,protected_roots=[self.protected])
            read=reopened.read(trusted_checkpoint=checkpoint(p['registry']));self.assertEqual(len(read['registry']['events']),2)
            if same:self.assertEqual(reopened.commit(p,expected_head=head,operation_token='shared'),successes[0]['receipt'])
            else:
                loser='token-1' if successes[0]['receipt']['operation_token']=='token-0' else 'token-0'
                with self.assertRaises(HeadConflict):reopened.commit(p,expected_head=head,operation_token=loser)
        print('CONCURRENCY_CASES distinct-token=1 identical-token=1')

    def test_cleanup_unknown_partial_and_os_failure_outcomes(self):
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        original_write=module.os.write
        def fail_write(fd,data):raise OSError('generated failure detail')
        with patch.object(module.os,'write',side_effect=fail_write):
            with self.assertRaises(module.StoreNotCommitted) as caught:store.commit(p,expected_head=head,operation_token='failure')
        self.assertEqual(caught.exception.commit_outcome,'not_committed');self.assertEqual(list(self.root.glob('.pending-*')),[])
        def replaced_cleanup(label):
            if label=='after:create:pending-snapshot':
                pending=self.root/'.pending-unsafe-snapshot'
                # Creation has happened but identity has not yet been registered;
                # an unrelated path must never be scavenged by a directory scan.
                (self.root/'unknown-partial').write_text('untouched')
        with patch.object(module,'_boundary',side_effect=replaced_cleanup),patch.object(module.os,'write',return_value=0):
            with self.assertRaises(module.StoreError):store.commit(p,expected_head=head,operation_token='unsafe')
        self.assertEqual((self.root/'unknown-partial').read_text(),'untouched')
        # Failure during required persistence is never ACKed.
        original_fsync=module.os.fsync
        def failure(label):
            if label=='before:fsync:committed-root':raise OSError('durability uncertain')
        with patch.object(module,'_boundary',side_effect=failure):
            with self.assertRaises(module.StoreDurabilityUnknown):store.commit(p,expected_head=head,operation_token='unsure')
        with patch.object(module.os,'fsync',side_effect=OSError('unsupported')):
            with self.assertRaises(module.StoreDurabilityUnknown):store.read(trusted_checkpoint=checkpoint(p['registry']))
        self.assertEqual(store.commit(p,expected_head=head,operation_token='unsure')['operation_token'],'unsure')

    def test_failed_owned_partial_cleanup_is_blocked_not_silently_ignored(self):
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        with patch.object(module.os,'write',return_value=0),patch.object(module.os,'unlink',side_effect=OSError('cleanup failed')):
            with self.assertRaises(module.StoreBlocked):store.commit(p,expected_head=head,operation_token='blocked')
        self.assertTrue((self.root/'.pending-blocked-snapshot').exists())

    def test_os_failure_matrix_and_ambiguous_replace_never_ack(self):
        from trasporto import authority_store as module
        _,steps,head,_=self.initialized();p=history('FREEZING')[-1]
        labels=['before:create:pending-snapshot','before:write:snapshot','before:fsync:pending-snapshot',
                'before:link:snapshot','before:unlink:snapshot','before:fsync:object-directory-snapshot',
                'before:fsync:object-root-snapshot','before:create:pending-commit',
                'before:create:pending-head','before:fsync:pending-head','before:replace:head',
                'after:replace:head','before:fsync:committed-root','before:ACK']
        for index,label in enumerate(labels):
            root=self.parent/('fault-'+str(index));shutil.copytree(self.root,root);store=self.store(root)
            def fail(selected):
                if selected==label:raise OSError('generated EIO')
            with self.subTest(label=label),patch.object(module,'_boundary',side_effect=fail):
                with self.assertRaises(module.StoreError) as caught:store.commit(p,expected_head=head,operation_token='fault')
            self.assertIn(caught.exception.commit_outcome,('not_committed','unknown','committed_unacknowledged'))
            self.assertNotIn('generated EIO',str(caught.exception))
        root=self.parent/'ambig';shutil.copytree(self.root,root);store=self.store(root);original=module.os.replace
        def ambiguous(*args,**kwargs):original(*args,**kwargs);raise OSError('reply lost')
        with patch.object(module.os,'replace',side_effect=ambiguous):
            with self.assertRaises(module.StoreDurabilityUnknown):store.commit(p,expected_head=head,operation_token='ambig')
        self.assertEqual(store.commit(p,expected_head=head,operation_token='ambig')['sequence'],2)

    def test_symlinks_fifos_duplicate_json_device_and_read_budget(self):
        from trasporto import authority_store as module
        store,steps,_,_=self.initialized();cp=checkpoint(steps[0]['registry']);marker=self.root/'authoritative-head'
        original=marker.read_bytes();marker.unlink();marker.symlink_to(self.protected/'missing')
        with self.assertRaises(module.StoreError):store.read(trusted_checkpoint=cp)
        marker.unlink();os.mkfifo(marker,0o600)
        with self.assertRaises(module.StoreError):store.read(trusted_checkpoint=cp)
        marker.unlink();marker.write_bytes(b'{"schema":2,"schema":2}\n');marker.chmod(0o600)
        with self.assertRaises(module.StoreError):store.read(trusted_checkpoint=cp)
        marker.write_bytes(original)
        with patch.object(module,'MAX_READ_BYTES',1):
            with self.assertRaises(module.StoreError):store.read(trusted_checkpoint=cp)
        original_info=module._info
        def wrong_device(info,**kwargs):
            if kwargs.get('device') is not None:kwargs['device']=info.st_dev+1
            return original_info(info,**kwargs)
        with patch.object(module,'_info',side_effect=wrong_device):
            with self.assertRaises(module.StoreError):store.read(trusted_checkpoint=cp)
        # Unknown partial names and content-addressed garbage are not scavenged.
        (self.root/'unknown-lock').write_text('untouched')
        store.read(trusted_checkpoint=cp);self.assertTrue((self.root/'unknown-lock').exists())

    def test_inode_swap_before_publish_and_existing_object_conflict(self):
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        destination=self.root/'snapshots'/(p['registry']['registry_digest']+'.json')
        destination.write_bytes(b'wrong\n');destination.chmod(0o600)
        with self.assertRaises(module.StoreBlocked):store.commit(p,expected_head=head,operation_token='clash')
        destination.unlink()
        original=store._identity
        def swapped(root,parent):raise module.StoreBlocked()
        with patch.object(store,'_identity',side_effect=swapped):
            with self.assertRaises(module.StoreBlocked):store.commit(p,expected_head=head,operation_token='swapped')
        self.assertEqual(store.read(trusted_checkpoint=checkpoint(p['predecessor']))['head'],head)

    def test_existing_token_with_malformed_changed_raw_proposal_is_token_conflict(self):
        from trasporto.authority_store import TokenConflict
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        store.commit(p,expected_head=head,operation_token='freeze')
        bad=copy.deepcopy(p);bad['event']['state']['epoch']=True
        with self.assertRaises(TokenConflict):store.commit(bad,expected_head=head,operation_token='freeze')

    def test_reused_prepared_inode_must_be_fsynced_before_head_publication(self):
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        orphan=self.root/'snapshots'/(p['registry']['registry_digest']+'.json')
        orphan.write_bytes(canonical(p['registry'])+b'\n');orphan.chmod(0o600);identity=orphan.stat()
        original=module.os.fsync
        def fail_existing(fd):
            info=os.fstat(fd)
            if (info.st_dev,info.st_ino)==(identity.st_dev,identity.st_ino):raise OSError('existing object cannot persist')
            return original(fd)
        with patch.object(module.os,'fsync',side_effect=fail_existing):
            with self.assertRaises(module.StoreNotCommitted):store.commit(p,expected_head=head,operation_token='reuse')
        self.assertEqual(store.read(trusted_checkpoint=checkpoint(p['predecessor']))['head'],head)

    def test_api_read_budget_is_shared_with_durability_reread(self):
        from trasporto import authority_store as module
        store,steps,_,_=self.initialized();cp=checkpoint(steps[0]['registry'])
        one_pass=sum(p.stat().st_size for p in self.root.rglob('*') if p.is_file() and p.name!='local.lock')
        with patch.object(module,'MAX_READ_BYTES',one_pass+1):
            with self.assertRaises(module.StoreDurabilityUnknown):store.read(trusted_checkpoint=cp)

    def test_real_named_lock_replacement_blocks_publication(self):
        import fcntl
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        original=store._identity;held=[]
        def swap(root,parent):
            (self.root/'local.lock').rename(self.root/'retained-lock')
            fd=os.open(self.root/'local.lock',os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
            held.append(fd);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return original(root,parent)
        try:
            with patch.object(store,'_identity',side_effect=swap):
                with self.assertRaises(module.StoreBlocked):store.commit(p,expected_head=head,operation_token='swap')
            marker=json.loads((self.root/'authoritative-head').read_text())
            self.assertEqual(marker['commit_digest'],head['commit_digest'])
        finally:
            for fd in held:os.close(fd)

    def test_pending_swap_after_link_preserves_unknown_replacement(self):
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        pending=self.root/'.pending-owner-snapshot';kept=self.root/'retained-pending'
        def swap(label):
            if label=='after:link:snapshot':
                pending.rename(kept)
                fd=os.open(pending,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                try:os.write(fd,b'unknown sentinel')
                finally:os.close(fd)
        with patch.object(module,'_boundary',side_effect=swap):
            with self.assertRaises(module.StoreBlocked):store.commit(p,expected_head=head,operation_token='owner')
        self.assertTrue(pending.exists(),'unknown replacement was deleted')
        self.assertEqual(pending.read_bytes(),b'unknown sentinel');self.assertTrue(kept.exists())
        self.assertEqual(json.loads((self.root/'authoritative-head').read_text())['commit_digest'],head['commit_digest'])

    def test_pending_open_fd_retains_identity_after_name_unlink(self):
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        pending=self.root/'.pending-owner-snapshot';observed=[];retained=[]
        original=module.os.open
        def record_open(name,*args,**kwargs):
            fd=original(name,*args,**kwargs)
            if name==pending.name:observed.append(fd)
            return fd
        def swap(label):
            if label=='before:link:snapshot':
                fd=observed[0]
                try:retained.append(os.fstat(fd).st_nlink==1)
                except OSError:
                    retained.append(False);raise
                pending.unlink()
                replacement=original(pending,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                try:os.write(replacement,b'unknown sentinel')
                finally:os.close(replacement)
                self.assertEqual(os.fstat(fd).st_nlink,0)
                self.assertNotEqual(os.fstat(fd).st_ino,pending.stat().st_ino)
        with patch.object(module.os,'open',side_effect=record_open),patch.object(module,'_boundary',side_effect=swap):
            with self.assertRaises(module.StoreError):store.commit(p,expected_head=head,operation_token='owner')
        self.assertEqual(retained,[True],'owned descriptor closed before publication')
        self.assertEqual(pending.read_bytes(),b'unknown sentinel')
        for fd in observed:
            with self.assertRaises(OSError):os.fstat(fd)

    def _teardown_case(self,operation):
        from trasporto import authority_store as module
        if operation=='initialize':
            store=self.store();p=history('GENESIS')[0];head=None
        else:
            store,_,head,_=self.initialized();p=history('FREEZING')[-1]
            if operation=='replay':store.commit(p,expected_head=head,operation_token='close')
        original_close=module.os.close;original_identity=store._identity;tracked=[];failed=[]
        def identities(root,parent):
            tracked.extend([root,parent]);return original_identity(root,parent)
        def close(fd):
            original_close(fd)
            if tracked and fd==store._lock_fd and not failed:
                failed.append(fd);raise OSError('private generated close detail')
        with patch.object(store,'_identity',side_effect=identities),patch.object(module.os,'close',side_effect=close):
            with self.assertRaises(module.StoreError) as caught:
                if operation=='initialize':store.initialize(p,operation_token='close')
                else:store.commit(p,expected_head=head,operation_token='close')
        self.assertEqual(caught.exception.commit_outcome,'committed_unacknowledged')
        self.assertNotIn('private generated',str(caught.exception))
        for fd in tracked:
            with self.assertRaises(OSError):os.fstat(fd)
        self.assertEqual(store.read(trusted_checkpoint=checkpoint(p['registry']))['registry'],p['registry'])

    def test_initialize_teardown_error_preserves_selected_outcome(self):self._teardown_case('initialize')
    def test_new_commit_teardown_error_preserves_selected_outcome(self):self._teardown_case('commit')
    def test_replay_teardown_error_preserves_selected_outcome(self):self._teardown_case('replay')

    def test_initialize_revalidates_mutated_raw_genesis_under_lock(self):
        from trasporto import authority_store as module
        store=self.store();p=history('GENESIS')[0]
        def mutate(label):
            if label=='after:fsync:root-initial':p['executed']=True
        with patch.object(module,'_boundary',side_effect=mutate):
            with self.assertRaises(module.StoreError):store.initialize(p,operation_token='mutated')
        self.assertFalse((self.root/'authoritative-head').exists())

    def test_initialize_publishes_isolated_validated_input(self):
        from trasporto import authority_store as module
        store=self.store();p=history('GENESIS')[0];expected=copy.deepcopy(p);original=store._publish
        def mutate(*args,**kwargs):
            p['registry']['events'][0]['state']['epoch']=9
            return original(*args,**kwargs)
        receipt=None
        with patch.object(store,'_publish',side_effect=mutate):
            try:receipt=store.initialize(p,operation_token='solo')
            except module.StoreError:pass
        self.assertIsNotNone(receipt,'publication used mutable caller tree after validation')
        self.assertEqual(receipt['epoch'],1)
        self.assertEqual(store.read(trusted_checkpoint=checkpoint(expected['registry']))['registry'],expected['registry'])

    def test_real_root_and_parent_inode_replacements_block_publication(self):
        from trasporto import authority_store as module
        for role in ('root','parent'):
            with self.subTest(role=role):
                if self.root.exists():shutil.rmtree(self.root)
                store,_,head,_=self.initialized();p=history('FREEZING')[-1];original=store._identity
                retained=self.base/('retained-'+role)
                def swap(root,parent):
                    if role=='root':
                        self.root.rename(retained);self.root.mkdir(mode=0o700)
                    else:
                        self.parent.rename(retained);self.parent.mkdir(mode=0o700)
                    return original(root,parent)
                with patch.object(store,'_identity',side_effect=swap):
                    with self.assertRaises(module.StoreBlocked):store.commit(p,expected_head=head,operation_token='inode')
                selected=retained/'authoritative-head' if role=='root' else retained/'store'/'authoritative-head'
                self.assertEqual(json.loads(selected.read_text())['commit_digest'],head['commit_digest'])
                if role=='root':shutil.rmtree(self.root);retained.rename(self.root)
                else:self.parent.rmdir();retained.rename(self.parent)

    def test_uid_mismatch_refuses_generated_store(self):
        from trasporto import authority_store as module
        store,steps,_,_=self.initialized();original=module.os.fstat
        def mismatch(fd):
            values=list(original(fd));values[4]=os.getuid()+1;return os.stat_result(values)
        with patch.object(module.os,'fstat',side_effect=mismatch):
            with self.assertRaises(module.StoreError):store.read(trusted_checkpoint=checkpoint(steps[0]['registry']))

    def test_conservative_casefold_and_nfc_alias_exclusions(self):
        from trasporto.authority_store import AuthorityStore,StorePathError
        for parent_name,alias_name in [('Case','CASE'),('Caf\u00e9','Cafe\u0301')]:
            parent=self.base/parent_name;parent.mkdir(mode=0o700)
            alias=self.base/alias_name;root=parent/'store'
            # Literal siblings: ordinary parent/child containment cannot reject.
            self.assertNotEqual(parent,alias);self.assertNotIn(parent,alias.parents)
            self.assertNotIn(alias,parent.parents)
            accepted=AuthorityStore(root,allowed_parent=parent,protected_roots=[self.protected])
            self.assertEqual(accepted.root,root);self.assertFalse(root.exists())
            with self.subTest(alias=alias_name),self.assertRaises(StorePathError):
                AuthorityStore(root,allowed_parent=parent,protected_roots=[alias])
            self.assertFalse(root.exists())

    def test_unambiguous_unicode_and_spaces_store_acceptance(self):
        from trasporto.authority_store import AuthorityStore
        parent=self.base/'generated caf\u00e9 parent';parent.mkdir(mode=0o700)
        store=AuthorityStore(parent/'store space',allowed_parent=parent,protected_roots=[self.protected])
        p=history('GENESIS')[0];receipt=store.initialize(p,operation_token='utf8')
        self.assertEqual(store.read(trusted_checkpoint=checkpoint(p['registry']))['receipt'],receipt)

    def test_final_pending_and_lock_recheck_at_actual_marker_selection(self):
        import fcntl
        from trasporto import authority_store as module
        for target in ('head','lock','object'):
            if self.root.exists():shutil.rmtree(self.root)
            store,_,head,_=self.initialized();p=history('FREEZING')[-1];held=[];unknown=None
            def swap(label):
                nonlocal unknown
                if label!='before:replace:head':return
                if target=='head':unknown=self.root/'.pending-check-head'
                elif target=='lock':unknown=self.root/'local.lock'
                else:unknown=self.root/'snapshots'/(p['registry']['registry_digest']+'.json')
                unknown.rename(self.root/('retained-'+target))
                fd=os.open(unknown,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600);held.append(fd)
                if target=='lock':fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                else:os.write(fd,b'unknown sentinel')
            try:
                with self.subTest(target=target),patch.object(module,'_boundary',side_effect=swap):
                    with self.assertRaises(module.StoreBlocked):store.commit(p,expected_head=head,operation_token='check')
                self.assertTrue(unknown.exists())
                self.assertEqual(json.loads((self.root/'authoritative-head').read_text())['commit_digest'],head['commit_digest'])
            finally:
                for fd in held:os.close(fd)

    def test_pending_close_error_still_attempts_all_session_closes(self):
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        original=module.os.close;owned=[];failed=[]
        def hook(label):
            if label=='before:ACK':owned.extend(fd for _,fd,_ in store._pending)
        def close(fd):
            original(fd)
            if owned and fd==owned[0] and not failed:failed.append(fd);raise OSError('generated close failure')
        with patch.object(module,'_boundary',side_effect=hook),patch.object(module.os,'close',side_effect=close):
            with self.assertRaises(module.StoreError) as caught:store.commit(p,expected_head=head,operation_token='close')
        self.assertEqual(caught.exception.commit_outcome,'committed_unacknowledged')
        for fd in owned+[store._lock_fd]:
            with self.assertRaises(OSError):os.fstat(fd)

    def test_read_close_error_still_closes_its_directory_descriptor(self):
        from trasporto import authority_store as module
        store,steps,_,_=self.initialized();original=module.os.open;original_close=module.os.close
        directories=[];filefds=[];failed=[]
        def opened(name,*args,**kwargs):
            fd=original(name,*args,**kwargs)
            if name=='authoritative-head':directories.append(kwargs['dir_fd']);filefds.append(fd)
            return fd
        def close(fd):
            original_close(fd)
            if fd in filefds and not failed:failed.append(fd);raise OSError('generated read close error')
        with patch.object(module.os,'open',side_effect=opened),patch.object(module.os,'close',side_effect=close):
            with self.assertRaises(module.StoreError):store.read(trusted_checkpoint=checkpoint(steps[0]['registry']))
        self.assertTrue(failed)
        for fd in directories:
            with self.assertRaises(OSError):os.fstat(fd)

    def test_path_walk_close_error_closes_newly_opened_descriptor(self):
        from trasporto import authority_store as module
        original_open=module.os.open;original_close=module.os.close;owned=[];failed=[]
        def opened(*args,**kwargs):
            fd=original_open(*args,**kwargs);owned.append(fd);return fd
        def close(fd):
            original_close(fd)
            if not failed:failed.append(fd);raise OSError('generated close failure')
        with patch.object(module.os,'open',side_effect=opened),patch.object(module.os,'close',side_effect=close):
            with self.assertRaises(OSError):module._walk(self.parent)
        for fd in owned:
            with self.assertRaises(OSError):os.fstat(fd)

    def test_pending_fstat_error_does_not_leak_created_descriptor(self):
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        original_open=module.os.open;original_fstat=module.os.fstat;owned=[];failed=[]
        def opened(name,*args,**kwargs):
            fd=original_open(name,*args,**kwargs)
            if name=='.pending-stat-snapshot':owned.append(fd)
            return fd
        def stat(fd):
            if fd in owned and not failed:failed.append(fd);raise OSError('generated stat failure')
            return original_fstat(fd)
        with patch.object(module.os,'open',side_effect=opened),patch.object(module.os,'fstat',side_effect=stat):
            with self.assertRaises(module.StoreError):store.commit(p,expected_head=head,operation_token='stat')
        for fd in owned:
            with self.assertRaises(OSError):os.fstat(fd)

    def test_actual_crashes_at_owned_partial_cleanup_boundaries(self):
        store,steps,head,oldreceipt=self.initialized();p=history('FREEZING')[-1]
        baseline=self.parent/'cleanup-baseline';shutil.copytree(self.root,baseline)
        payload={'root':str(baseline),'parent':str(self.parent),'protected':str(self.protected),
                 'action':'commit','proposal':p,'head':head,'token':'clean','fail_label':'after:create:pending-snapshot'}
        result=self.worker(payload,'cleanup-baseline');self.assertEqual(result.returncode,0,result.stderr)
        report=json.loads(result.stdout);self.assertEqual(report['error'],'StoreNotCommitted')
        labels=report['labels'];indices=[i for i,label in enumerate(labels) if label in ('before:unlink:owned-partial','after:unlink:owned-partial')]
        self.assertEqual(len(indices),2)
        for index in indices:
            root=self.parent/('cleanup-crash-'+str(index));shutil.copytree(self.root,root)
            result=self.worker({**payload,'root':str(root),'crash_at':index},'cleanup-input-'+str(index))
            self.assertEqual(result.returncode,91,(labels[index],result.stderr,result.stdout))
            self.assertEqual((root/'.pending-clean-snapshot').exists(),labels[index].startswith('before:'))
            read=self.store(root).read(trusted_checkpoint=checkpoint(steps[0]['registry']))
            self.assertEqual(read['receipt'],oldreceipt);self.assertEqual(read['head'],head)
        print('CLEANUP_CRASH_BOUNDARIES total=2')

    def test_busy_attempt_cannot_reset_held_session_publication_outcome(self):
        from trasporto import authority_store as module
        store,_,head,_=self.initialized();p=history('FREEZING')[-1]
        original=module.os.close;failed=[];busy=[]
        def hook(label):
            if label=='before:ACK':
                try:store.read(trusted_checkpoint=checkpoint(p['registry']))
                except module.StoreBusy:busy.append(True)
        def close(fd):
            original(fd)
            if busy and fd==store._lock_fd and not failed:
                failed.append(fd);raise OSError('generated close failure')
        with patch.object(module,'_boundary',side_effect=hook),patch.object(module.os,'close',side_effect=close):
            with self.assertRaises(module.StoreError) as caught:store.commit(p,expected_head=head,operation_token='busy')
        self.assertEqual(busy,[True]);self.assertEqual(caught.exception.commit_outcome,'committed_unacknowledged')
        self.assertEqual(store.read(trusted_checkpoint=checkpoint(p['registry']))['registry'],p['registry'])
