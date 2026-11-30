import copy
import datetime as dt
import fcntl
import unittest
from pathlib import Path
from support import Fixture

NOW=dt.datetime(2030,1,1,tzinfo=dt.timezone.utc)
class Lifecycle(Fixture,unittest.TestCase):
    def setup_state(self):
        from trasporto.plans import make_plan
        from trasporto.integrity import digest
        from trasporto.lifecycle import new_state,binding
        p=make_plan(self.raw,'op-1');s=new_state(p,digest(p),epoch=7)
        return s,binding(s)
    def evidence(self,s,evidence_kind,**overrides):
        kind=evidence_kind
        from trasporto.lifecycle import binding
        e=dict(binding(s),kind=kind,attestation='external',observer='operator-a',timestamp=NOW.isoformat(),
               host=s['source'] if kind=='source_release' else s['target'])
        if kind=='source_release':e['writer_count']=0
        elif kind=='target_activation':e['writer_count']=1
        else:e['checks']={'data_integrity':True,'isolated_target':True}
        e.update(overrides);return e
    def step(self,s,action,e=None):
        from trasporto.lifecycle import transition,binding
        return transition(s,action,binding(s),evidence=e,now=NOW)
    def test_complete_pure_sequence(self):
        s,_=self.setup_state();original=copy.deepcopy(s)
        frozen=self.step(s,'freeze');self.assertEqual(s,original)
        self.assertEqual(frozen['phase'],'FREEZING')
        cut=self.step(frozen,'release',self.evidence(frozen,'source_release'))
        active=self.step(cut,'activate',self.evidence(cut,'target_activation'))
        self.assertEqual(active['phase'],'VERIFYING')
        done=self.step(active,'verify',self.evidence(active,'target_verification'))
        self.assertEqual(done['phase'],'ACTIVE');self.assertTrue(done['closed']);self.assertEqual(done['revision'],4)
        with self.assertRaises(ValueError):self.step(done,'freeze')
    def test_unknown_missing_nonzero_writers_and_stale_evidence_block(self):
        frozen=self.step(self.setup_state()[0],'freeze')
        for value in (None,'unknown',1,True):
            with self.assertRaises(ValueError):self.step(frozen,'release',self.evidence(frozen,'source_release',writer_count=value))
        for changed in ({'timestamp':'2020-01-01T00:00:00Z'},{'timestamp':'2031-01-01T00:00:00Z'}, {'attestation':'signed'}, {'host':'unknown'}, {'kind':'target_activation'}):
            with self.assertRaises(ValueError):self.step(frozen,'release',self.evidence(frozen,'source_release',**changed))
        with self.assertRaises(ValueError):self.step(frozen,'release')
    def test_exact_binding_wrong_phase_and_changed_authorization(self):
        from trasporto.lifecycle import transition
        s,b=self.setup_state()
        for key in b:
            bad=dict(b);bad[key]='wrong'
            with self.subTest(key=key),self.assertRaises(ValueError):transition(s,'freeze',bad,now=NOW)
        with self.assertRaises(ValueError):self.step(s,'activate')
        frozen=self.step(s,'freeze');e=self.evidence(frozen,'source_release');e['epoch']=6
        with self.assertRaises(ValueError):self.step(frozen,'release',e)
    def test_activation_verification_missing_and_fail_cancel_are_terminal(self):
        s=self.step(self.setup_state()[0],'freeze');s=self.step(s,'release',self.evidence(s,'source_release'))
        with self.assertRaises(ValueError):self.step(s,'activate')
        s=self.step(s,'activate',self.evidence(s,'target_activation'))
        with self.assertRaises(ValueError):self.step(s,'verify',self.evidence(s,'target_verification',checks={'data_integrity':True}))
        failed=self.step(s,'fail');self.assertEqual(failed['phase'],'ROLLBACK_REQUIRED')
        self.assertNotIn('restart',str(failed))
        canceled=self.step(self.setup_state()[0],'cancel');self.assertEqual(canceled['phase'],'CANCELLED');self.assertTrue(canceled['closed'])
        with self.assertRaises(ValueError):self.step(canceled,'freeze')
    def test_local_store_atomic_exclusive_stale_and_nonblocking_lock(self):
        from trasporto.lifecycle import StateStore
        s,_=self.setup_state();store=StateStore(self.root/'operation')
        store.create(s)
        with self.assertRaises(ValueError):store.create(s)
        fresh=store.apply(s,'freeze',now=NOW)
        self.assertEqual(store.read(),fresh)
        with self.assertRaises(ValueError):store.apply(s,'freeze',now=NOW)
        with open(store.lock_path,'a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(ValueError):store.apply(fresh,'fail',now=NOW)
        self.assertEqual(store.read(),fresh)
    def test_cancel_only_before_release_and_malformed_bindings_safe(self):
        from trasporto.lifecycle import transition,binding
        initial,_=self.setup_state()
        for s in (initial,self.step(initial,'freeze')):
            self.assertEqual(self.step(s,'cancel')['phase'],'CANCELLED')
        frozen=self.step(initial,'freeze');cut=self.step(frozen,'release',self.evidence(frozen,'source_release'))
        with self.assertRaises(ValueError):self.step(cut,'cancel')
        self.assertEqual(self.step(cut,'fail')['phase'],'ROLLBACK_REQUIRED')
    def test_malformed_binding_digests_and_phase_are_safe(self):
        from trasporto.lifecycle import transition,binding
        initial,_=self.setup_state()
        for field,value in (('phase',[]),('generation','invalid'),('plan_digest',None),('source',initial['target'])):
            bad=copy.deepcopy(initial);bad[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):transition(bad,'freeze',binding(bad),now=NOW)
    def coherent_states(self):
        initial,_=self.setup_state()
        freezing=self.step(initial,'freeze')
        cutover=self.step(freezing,'release',self.evidence(freezing,'source_release'))
        verifying=self.step(cutover,'activate',self.evidence(cutover,'target_activation'))
        terminal=self.step(verifying,'verify',self.evidence(verifying,'target_verification'))
        return initial,freezing,cutover,verifying,terminal
    def test_forged_verifying_without_predecessors_cannot_create_or_verify(self):
        from trasporto.lifecycle import StateStore
        forged,_=self.setup_state();forged['phase']='VERIFYING'
        store=StateStore(self.root/'forged-operation')
        with self.subTest(boundary='create'),self.assertRaises(ValueError):store.create(forged)
        with self.subTest(boundary='create-no-side-effect'):self.assertFalse(store.directory.exists())
        with self.subTest(boundary='transition'),self.assertRaises(ValueError):self.step(forged,'verify',self.evidence(forged,'target_verification'))
    def test_persisted_phase_revision_closed_history_coherence(self):
        from trasporto.lifecycle import StateStore
        initial,freezing,cutover,verifying,terminal=self.coherent_states()
        malformed=[]
        for valid in (initial,freezing,cutover,verifying,terminal):
            for key,value in (('revision',10),('closed',not valid['closed'])):
                bad=copy.deepcopy(valid);bad[key]=value;malformed.append(bad)
        for phase,revision,evidence in (('CUTOVER',2,[]),('VERIFYING',3,[cutover['evidence'][0]]),
                                         ('ACTIVE',4,verifying['evidence']),('CANCELLED',3,cutover['evidence']),
                                         ('ROLLBACK_REQUIRED',4,[])):
            bad=copy.deepcopy(initial);bad.update(phase=phase,revision=revision,evidence=evidence,closed=phase in ('ACTIVE','CANCELLED','ROLLBACK_REQUIRED'))
            malformed.append(bad)
        for i,bad in enumerate(malformed):
            with self.subTest(case=i),self.assertRaises(ValueError):StateStore(self.root/f'bad-{i}').create(bad)
        store=StateStore(self.root/'corrupt-history');store.create(initial)
        store.path.write_text(__import__('json').dumps(malformed[0]))
        with self.assertRaises(ValueError):store.read()
    def test_history_exact_binding_types_fields_and_order_required(self):
        from trasporto.lifecycle import StateStore
        _,_,_,_,terminal=self.coherent_states()
        variants=[]
        for key in ('operation','generation','source','target','epoch','plan_digest'):
            bad=copy.deepcopy(terminal);bad['evidence'][0][key]=True if key=='epoch' else 'different'
            variants.append(bad)
        for key,value in (('writer_count',True),('kind','target_activation'),('timestamp','2030-01-01T00:00:00'),('unknown','field')):
            bad=copy.deepcopy(terminal);bad['evidence'][0][key]=value;variants.append(bad)
        bad=copy.deepcopy(terminal);bad['evidence'][0]=None;variants.append(bad)
        bad=copy.deepcopy(terminal);bad['evidence'].reverse();variants.append(bad)
        bad=copy.deepcopy(terminal);del bad['evidence'][1]['writer_count'];variants.append(bad)
        bad=copy.deepcopy(terminal);bad['evidence'][1]['timestamp']=(NOW-dt.timedelta(seconds=1)).isoformat();variants.append(bad)
        bad=copy.deepcopy(terminal);bad['evidence'][2]['checks']['data_integrity']=1;variants.append(bad)
        for i,bad in enumerate(variants):
            with self.subTest(case=i),self.assertRaises(ValueError):StateStore(self.root/f'bad-history-{i}').create(bad)
    def test_valid_old_history_readable_but_new_stale_evidence_refused(self):
        from trasporto.lifecycle import StateStore,transition,binding
        initial,freezing,cutover,verifying,terminal=self.coherent_states()
        later=NOW+dt.timedelta(days=2)
        states=[initial,freezing,cutover,verifying,terminal]
        states.extend(self.step(s,'fail') for s in (initial,freezing,cutover,verifying))
        states.extend(self.step(s,'cancel') for s in (initial,freezing))
        for i,state in enumerate(states):
            store=StateStore(self.root/f'valid-history-{i}');store.create(state)
            self.assertEqual(store.read(),state)
        with self.assertRaises(ValueError):transition(verifying,'verify',binding(verifying),evidence=self.evidence(verifying,'target_verification'),now=later)
        fresh=self.evidence(verifying,'target_verification',timestamp=later.isoformat())
        done=transition(verifying,'verify',binding(verifying),evidence=fresh,now=later)
        self.assertTrue(done['closed'])
        store=StateStore(self.root/'old-terminal');store.create(done);self.assertEqual(store.read(),done)
    def test_new_evidence_cannot_precede_admitted_history(self):
        from trasporto.lifecycle import transition,binding
        _,_,cutover,_,_=self.coherent_states()
        earlier=self.evidence(cutover,'target_activation',timestamp=(NOW-dt.timedelta(seconds=1)).isoformat())
        with self.assertRaises(ValueError):transition(cutover,'activate',binding(cutover),evidence=earlier,now=NOW)
