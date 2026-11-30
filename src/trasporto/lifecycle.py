"""Pure single-writer bookkeeping. External attestations are NOT fencing/signatures.

StateStore uses a local nonblocking advisory lock, not quorum or a network lock.
No function executes a service, channel, SQL operation or remote call.
"""
import copy
import datetime as dt
import fcntl
import os
import re
import tempfile
from pathlib import Path
from .integrity import SafeError,canonical,digest,exclusive_json,fields,fresh_directory,read_json,safe_path,identifier
from .plans import verify_plan

BINDING=('operation','generation','source','target','epoch','plan_digest')
PHASES={'ACTIVE','FREEZING','CUTOVER','VERIFYING','ROLLBACK_REQUIRED','CANCELLED'}
EVIDENCE_ORDER=('source_release','target_activation','target_verification')
# (revision, closed) -> exact predecessor-attestation count. Terminal failures
# identify the last admitted phase; they never imply restored source custody.
COHERENCE={
    'ACTIVE':{(0,False):0,(4,True):3},
    'FREEZING':{(1,False):0},
    'CUTOVER':{(2,False):1},
    'VERIFYING':{(3,False):2},
    'ROLLBACK_REQUIRED':{(1,True):0,(2,True):0,(3,True):1,(4,True):2},
    'CANCELLED':{(1,True):0,(2,True):0},
}

def binding(state):return {key:state[key] for key in BINDING}

def _state(state):
    fields(state,('schema',*BINDING,'phase','revision','closed','evidence'))
    if type(state['schema']) is not int or state['schema']!=1 or not isinstance(state['phase'],str) or state['phase'] not in PHASES:
        raise SafeError('invalid lifecycle state')
    if type(state['epoch']) is not int or state['epoch']<1 or type(state['revision']) is not int or state['revision']<0 or type(state['closed']) is not bool or not isinstance(state['evidence'],list):
        raise SafeError('invalid lifecycle state')
    for key in ('operation','source','target'):identifier(state[key])
    if state['source']==state['target']:raise SafeError('source and target identities must differ')
    for key in ('generation','plan_digest'):
        if not isinstance(state[key],str) or not re.fullmatch('[0-9a-f]{64}',state[key]):raise SafeError('invalid lifecycle digest binding')
    count=COHERENCE[state['phase']].get((state['revision'],state['closed']))
    if count is None or len(state['evidence'])!=count:
        raise SafeError('incoherent lifecycle phase, revision or predecessor history')
    previous=None
    for record,kind in zip(state['evidence'],EVIDENCE_ORDER[:count]):
        # Persisted evidence must stay structurally valid forever. Freshness is
        # checked only at NEW admission, never when reading historical records.
        stamp=_attestation(state,record,kind)
        if previous is not None and stamp<previous:
            raise SafeError('lifecycle evidence chronology mismatch')
        previous=stamp

def new_state(plan,trusted_digest,*,epoch):
    verify_plan(plan,trusted_digest)
    if plan['blockers']:raise SafeError('plan contains resource blockers')
    if type(epoch) is not int or epoch<1:raise SafeError('positive exact epoch required')
    return {'schema':1,'operation':plan['operation'],'generation':plan['generation'],
            'source':plan['profile']['source']['machine_id'],'target':plan['profile']['target']['machine_id'],
            'epoch':epoch,'plan_digest':trusted_digest,'phase':'ACTIVE','revision':0,'closed':False,'evidence':[]}

def _attestation(state,evidence,kind,now=None):
    specific=('writer_count',) if kind!='target_verification' else ('checks',)
    fields(evidence,(*BINDING,'kind','attestation','observer','timestamp','host',*specific))
    if any(type(evidence[key]) is not type(state[key]) or evidence[key]!=state[key] for key in BINDING):
        raise SafeError('evidence instance binding mismatch')
    if evidence['kind']!=kind or evidence['attestation']!='external':raise SafeError('typed external attestation required')
    identifier(evidence['observer'])
    if evidence['host']!=state['source' if kind=='source_release' else 'target']:raise SafeError('evidence host mismatch')
    try:
        stamp=dt.datetime.fromisoformat(evidence['timestamp'])
        if stamp.tzinfo is None:raise ValueError()
        if now is not None and (not isinstance(now,dt.datetime) or now.tzinfo is None):raise ValueError()
    except (ValueError,TypeError):raise SafeError('timezone-aware evidence timestamp required') from None
    if now is not None:
        age=(now-stamp).total_seconds()
        if age<0 or age>300:raise SafeError('stale or future evidence refused')
    if kind!='target_verification':
        expected=0 if kind=='source_release' else 1
        if type(evidence['writer_count']) is not int or evidence['writer_count']!=expected:
            raise SafeError('externally attested exact writer count required')
    else:
        fields(evidence['checks'],('data_integrity','isolated_target'))
        if any(value is not True for value in evidence['checks'].values()):raise SafeError('incomplete target verification')
    return stamp

def transition(state,action,authorization,*,evidence=None,now=None):
    _state(state);fields(authorization,BINDING)
    if state['closed']:raise SafeError('lifecycle instance is closed')
    if any(type(authorization[key]) is not type(state[key]) or authorization[key]!=state[key] for key in BINDING):
        raise SafeError('changed lifecycle authorization')
    now=now or dt.datetime.now(dt.timezone.utc)
    routes={'freeze':('ACTIVE','FREEZING',None),'release':('FREEZING','CUTOVER','source_release'),
            'activate':('CUTOVER','VERIFYING','target_activation'),'verify':('VERIFYING','ACTIVE','target_verification')}
    if action in ('fail','cancel'):
        if action=='cancel' and state['phase'] not in ('ACTIVE','FREEZING'):
            raise SafeError('cancellation after release refused; record failure and reconcile manually')
        target='ROLLBACK_REQUIRED' if action=='fail' else 'CANCELLED'
        if evidence is not None:raise SafeError('unexpected lifecycle evidence')
    elif action in routes:
        phase,target,kind=routes[action]
        if state['phase']!=phase:raise SafeError('wrong lifecycle phase')
        if kind:_attestation(state,evidence,kind,now)
        elif evidence is not None:raise SafeError('unexpected lifecycle evidence')
    else:raise SafeError('unknown lifecycle action')
    result=copy.deepcopy(state);result['phase']=target;result['revision']+=1
    result['closed']=action in ('verify','cancel','fail')
    if evidence is not None:result['evidence'].append(copy.deepcopy(evidence))
    _state(result)
    return result

class StateStore:
    """An operation-owned directory; replace only this store's mutable state file."""
    def __init__(self,directory):
        self.directory=safe_path(directory);self.path=self.directory/'state.json';self.lock_path=self.directory/'local.lock'
    def create(self,state):
        _state(state);fresh_directory(self.directory)
        exclusive_json(self.path,state)
        fd=os.open(self.lock_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
    def read(self):
        state=read_json(self.path);_state(state);return state
    def apply(self,expected,action,*,evidence=None,now=None):
        safe_path(self.lock_path);safe_path(self.path)
        try:
            fd=os.open(self.lock_path,os.O_RDWR|os.O_NOFOLLOW)
            with os.fdopen(fd,'r+b') as lock:
                try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:raise SafeError('local lifecycle lock busy') from None
                current=self.read()
                if digest(current)!=digest(expected):raise SafeError('stale lifecycle revision')
                updated=transition(current,action,binding(expected),evidence=evidence,now=now)
                temp=None
                try:
                    descriptor,temp=tempfile.mkstemp(prefix='.state-',dir=self.directory)
                    with os.fdopen(descriptor,'wb') as stream:
                        stream.write(canonical(updated)+b'\n');stream.flush();os.fsync(stream.fileno())
                    os.replace(temp,self.path);temp=None
                    directory_fd=os.open(self.directory,os.O_RDONLY)
                    try:os.fsync(directory_fd)
                    finally:os.close(directory_fd)
                finally:
                    if temp is not None:Path(temp).unlink(missing_ok=True)
                return updated
        except OSError as exc:raise SafeError('local state update failed') from exc
