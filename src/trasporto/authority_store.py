"""Explicit local fixture store. A local marker is not authenticated remote authority."""
from contextlib import contextmanager
import fcntl
import copy
import json
import os
from pathlib import Path
import stat
from .integrity import SafeError, canonical, digest, safe_path, contains, overlaps, fields
from . import authority as a
from .authority_events import verify_proposal, registry_data, _seal
from .evidence import LIMITS, schema, integer, ids

DIR_FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
FILE_FLAGS=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
MARKER_FIELDS=('schema','registry_id','commit_digest','marker_digest')
RECORD_FIELDS=('schema','registry_id','sequence','epoch','predecessor_commit_digest',
               'predecessor_snapshot_digest','snapshot_digest','event_hash','permit_digest',
               'operation_token','proposal_digest','receipt','commit_digest')
RECEIPT_FIELDS=('schema','status','registry_id','operation_token','proposal_digest',
                'predecessor_commit_digest','snapshot_digest','sequence','epoch','event_hash',
                'permit_digest','receipt_digest',*LIMITS)
MAX_READ_BYTES=128*1024*1024

class StoreError(SafeError):
    outcome='not_committed'
    def __init__(self, *, outcome=None):
        self.code=type(self).__name__
        self.commit_outcome=outcome or self.outcome
        super().__init__(self.code)
class StoreBusy(StoreError):pass
class StorePathError(StoreError):pass
class StoreBlocked(StoreError):pass
class HeadConflict(StoreError):pass
class TokenConflict(StoreError):pass
class StoreNotCommitted(StoreError):pass
class StoreCommitUnacknowledged(StoreError):outcome='committed_unacknowledged'
class StoreDurabilityUnknown(StoreError):outcome='unknown'

def _boundary(label):
    """Private fault-injection seam, never selected from environment or document."""

def _call(label, function, *args, **kwargs):
    _boundary('before:'+label)
    value=function(*args,**kwargs)
    _boundary('after:'+label)
    return value

def _close_all(*descriptors):
    error=None
    for fd in descriptors:
        if fd is None:continue
        try:os.close(fd)
        except OSError as exc:
            if error is None:error=exc
    if error is not None:raise error

def _same(left,right):return (left.st_dev,left.st_ino)==(right.st_dev,right.st_ino)

def _info(info, *, directory=False, device=None, links=1):
    if (not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)) or
            info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=(0o700 if directory else 0o600) or
            (not directory and info.st_nlink!=links) or device is not None and info.st_dev!=device):
        raise StoreBlocked()

def _walk(path):
    fd=os.open('/',DIR_FLAGS)
    try:
        for component in Path(path).parts[1:]:
            new=os.open(component,DIR_FLAGS,dir_fd=fd);old=fd;fd=new;os.close(old)
        return fd
    except BaseException:
        os.close(fd);raise

def _pairs(items):
    value={}
    for key,child in items:
        if key in value:raise StoreBlocked()
        value[key]=child
    return value

def _receipt(record):
    return _seal({'schema':2,'status':'committed',**{k:record[k] for k in
                 ('registry_id','operation_token','proposal_digest','predecessor_commit_digest',
                  'snapshot_digest','sequence','epoch','event_hash','permit_digest')},**LIMITS},'receipt_digest')

class AuthorityStore:
    def __init__(self,root,*,allowed_parent,protected_roots,s07_contexts=()):
        try:
            from .acceptance import PostActivationFixtureContext
            if type(s07_contexts) not in (list,tuple) or len(s07_contexts)>a.MAX_EVENTS:raise StorePathError()
            selected={}
            for pair in s07_contexts:
                if type(pair) not in (list,tuple) or len(pair)!=2 or type(pair[1]) is not PostActivationFixtureContext:raise StorePathError()
                a._hash(pair[0])
                if pair[0] in selected:raise StorePathError()
                selected[pair[0]]=pair[1]
            self.s07_contexts=selected
            self.root=safe_path(root);self.parent=safe_path(allowed_parent)
            if type(protected_roots) not in (list,tuple) or not 1<=len(protected_roots)<=64:raise StorePathError()
            protected=[safe_path(p) for p in protected_roots]
            if not self.parent.is_dir() or not contains(self.parent,self.root,strict=True):raise StorePathError()
            if any(overlaps(p,self.root) or overlaps(p,self.parent) for p in protected):raise StorePathError()
            fd=_walk(self.parent)
            try:_info(os.fstat(fd),directory=True)
            finally:os.close(fd)
            self.protected=tuple(protected)
        except (OSError,SafeError):raise StorePathError() from None

    def _s07_context(self,proposal):
        if type(proposal) is dict and proposal.get('schema')=='trasporto-s07-fixture-hard-accept-proposal-v1':
            context=self.s07_contexts.get(proposal.get('proposal_digest'))
            if context is None:raise StoreBlocked()
            return context
        return None

    @contextmanager
    def _session(self,*,create=False):
        parent=root=lock=None
        pending=[]
        # Invocation-local: a refused busy attempt must not reset the holder.
        outcome=['not_committed']
        try:
            # Repeat path exclusions on every operation, not just construction.
            if any(overlaps(p,self.root) or overlaps(p,self.parent) for p in self.protected):raise StorePathError()
            base=_walk(self.parent)
            try:
                _info(os.fstat(base),directory=True);device=os.fstat(base).st_dev
                parent=os.dup(base)
                for part in self.root.relative_to(self.parent).parts[:-1]:
                    new=os.open(part,DIR_FLAGS,dir_fd=parent)
                    try:_info(os.fstat(new),directory=True,device=device)
                    except BaseException:os.close(new);raise
                    old=parent;parent=new;os.close(old)
            finally:os.close(base)
            name=self.root.name
            if create:
                _call('create:root',os.mkdir,name,0o700,dir_fd=parent)
                _call('fsync:parent',os.fsync,parent)
            root=os.open(name,DIR_FLAGS,dir_fd=parent);_info(os.fstat(root),directory=True,device=device)
            if create:
                for directory in ('snapshots','permits','commits'):
                    _call('create:'+directory,os.mkdir,directory,0o700,dir_fd=root)
                    d=os.open(directory,DIR_FLAGS,dir_fd=root)
                    try:_call('fsync:'+directory,os.fsync,d)
                    finally:os.close(d)
                def create_lock():
                    nonlocal lock
                    lock=os.open('local.lock',os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=root)
                    return lock
                _call('create:lock',create_lock)
                _call('fsync:lock',os.fsync,lock);_call('fsync:root-initial',os.fsync,root)
            else:lock=os.open('local.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root)
            _info(os.fstat(lock),device=device)
            if os.fstat(lock).st_size!=0:raise StoreBlocked()
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise StoreBusy() from None
            self._lock_fd=lock;self._lock_identity=os.fstat(lock)
            self._outcome=outcome
            self._pending=pending;self._published=[]
            self._read_bytes=0
            yield root,parent
        except StoreError:raise
        except (OSError,SafeError,ValueError):raise StoreBlocked() from None
        finally:
            close_error=False
            for fd in [entry[1] for entry in pending]+[lock,root,parent]:
                if fd is None:continue
                try:os.close(fd)
                except OSError:close_error=True
            if close_error:
                if outcome[0]=='committed_unacknowledged':raise StoreCommitUnacknowledged() from None
                if outcome[0]=='unknown':raise StoreDurabilityUnknown() from None
                raise StoreBlocked() from None

    def _directory(self,root,name):
        fd=os.dup(root) if not name else os.open(name,DIR_FLAGS,dir_fd=root)
        try:_info(os.fstat(fd),directory=True,device=os.fstat(root).st_dev)
        except BaseException:os.close(fd);raise
        return fd

    def _read(self,root,directory,name,limit=8*1024*1024):
        folder=self._directory(root,directory);fd=None
        try:
            fd=os.open(name,FILE_FLAGS,dir_fd=folder);before=os.fstat(fd);_info(before,device=os.fstat(root).st_dev)
            if before.st_size>limit:raise StoreBlocked()
            data=_call('readback:'+directory,os.read,fd,limit+1)
            after=os.fstat(fd);_info(after,device=os.fstat(root).st_dev)
            if not _same(before,after) or before.st_size!=after.st_size or len(data)!=after.st_size or len(data)>limit:raise StoreBlocked()
            self._read_bytes+=len(data)
            if self._read_bytes>MAX_READ_BYTES:raise StoreBlocked()
            value=json.loads(data,object_pairs_hook=_pairs,parse_constant=lambda _:(_ for _ in ()).throw(StoreBlocked()))
            a._bounded(value)
            if data!=canonical(value)+b'\n':raise StoreBlocked()
            return value
        except (OSError,ValueError,UnicodeError,RecursionError):raise StoreBlocked() from None
        finally:
            _close_all(fd,folder)

    def _load(self,root):
        files={('','authoritative-head')}
        marker=self._read(root,'','authoritative-head',4096);a._fields(marker,MARKER_FIELDS);schema(marker['schema'])
        a._self_digest(marker,'marker_digest',marker['marker_digest']);a._hash(marker['commit_digest'])
        records=[];seen=set();head=marker['commit_digest']
        while head!=a.ZERO_HASH:
            if head in seen or len(records)>=a.MAX_EVENTS:raise StoreBlocked()
            seen.add(head);name=head+'.json';record=self._read(root,'commits',name,16384);files.add(('commits',name))
            fields(record,RECORD_FIELDS,('s07_envelope','s07_envelope_digest'));schema(record['schema']);a._self_digest(record,'commit_digest',head)
            if 's07_envelope' in record and 's07_envelope_digest' in record:raise StoreBlocked()
            for key in ('predecessor_commit_digest','predecessor_snapshot_digest','snapshot_digest','event_hash','proposal_digest'):a._hash(record[key])
            integer(record['sequence'],1);integer(record['epoch'],1);ids([record['operation_token']],1)
            records.append(record);head=record['predecessor_commit_digest']
        if not records:raise StoreBlocked()
        records.reverse();tokens={};previous=None;prior_commit=a.ZERO_HASH;prior_snapshot=a.ZERO_HASH
        current=records[-1];name=current['snapshot_digest']+'.json'
        registry=self._read(root,'snapshots',name);files.add(('snapshots',name))
        state,_,context,_=registry_data(registry)
        if len(records)!=len(registry['events']) or marker['registry_id']!=registry['registry_id']:raise StoreBlocked()
        for number,record in enumerate(records,1):
            if record['operation_token'] in tokens:raise StoreBlocked()
            name=record['snapshot_digest']+'.json'
            snapshot=registry if number==len(records) else self._read(root,'snapshots',name)
            files.add(('snapshots',name))
            expected=_seal({'schema':2,'registry_id':registry['registry_id'],'events':registry['events'][:number]},'registry_digest')
            if canonical(snapshot)!=canonical(expected):raise StoreBlocked()
            event=snapshot['events'][-1];permit=context['issued_permits'].get(event['event_hash'])
            pd=permit['permit_digest'] if permit else None
            expected_fields={'registry_id':registry['registry_id'],'sequence':number,'epoch':event['state']['epoch'],
                             'predecessor_commit_digest':prior_commit,'predecessor_snapshot_digest':prior_snapshot,
                             'snapshot_digest':snapshot['registry_digest'],'event_hash':event['event_hash'],'permit_digest':pd}
            if any(type(record[k]) is not type(v) or record[k]!=v for k,v in expected_fields.items()):raise StoreBlocked()
            if permit:
                name=pd+'.json';stored=self._read(root,'permits',name);files.add(('permits',name))
                if canonical(stored)!=canonical(permit):raise StoreBlocked()
            proposal={'schema':2,'predecessor':previous,'action':event['action'],'evidence':event['evidence'],
                      'authorization':event['authorization'],'policy':event['policy'],'admitted_at':event['admitted_at'],
                      'event':event,'registry':snapshot,'permit':permit,**LIMITS}
            if 's07_envelope' in record or 's07_envelope_digest' in record:
                if 's07_envelope_digest' in record:
                    ref=record['s07_envelope_digest'];a._hash(ref)
                    if ref!=record['proposal_digest']:raise StoreBlocked()
                    name=ref+'.json';envelope=self._read(root,'envelopes',name)
                    files.add(('envelopes',name))
                    a._self_digest(envelope,'proposal_digest',ref)
                else:envelope=record['s07_envelope']
                if type(envelope) is not dict or envelope.get('legacy_proposal')!=_seal(copy.deepcopy(proposal),'proposal_digest'):raise StoreBlocked()
                verify_proposal(envelope,s07_context=self._s07_context(envelope))
                if envelope['proposal_digest']!=record['proposal_digest']:raise StoreBlocked()
            elif digest(proposal)!=record['proposal_digest']:raise StoreBlocked()
            if canonical(record['receipt'])!=canonical(_receipt(record)):raise StoreBlocked()
            tokens[record['operation_token']]=record;previous=snapshot
            prior_commit=record['commit_digest'];prior_snapshot=snapshot['registry_digest']
        return {'marker':marker,'registry':registry,'permit':context['permit'],'records':records,
                'tokens':tokens,'files':files,'head':{'commit_digest':marker['commit_digest'],'snapshot_digest':registry['registry_digest']}}

    def _barrier(self,root,loaded):
        for directory,name in sorted(loaded['files']):
            folder=self._directory(root,directory);fd=None
            try:
                fd=os.open(name,FILE_FLAGS,dir_fd=folder);_info(os.fstat(fd),device=os.fstat(root).st_dev)
                _call('fsync:referenced-file',os.fsync,fd)
            finally:
                _close_all(fd,folder)
        for directory in sorted({'snapshots','permits','commits',''}|{d for d,_ in loaded['files']}):
            fd=self._directory(root,directory)
            try:_call('fsync:barrier-directory',os.fsync,fd)
            finally:os.close(fd)
        reloaded=self._load(root)
        if canonical(reloaded['marker'])!=canonical(loaded['marker']):raise StoreDurabilityUnknown()
        return reloaded

    def _identity(self,root,parent):
        held=os.fstat(self._lock_fd)
        named=os.stat('local.lock',dir_fd=root,follow_symlinks=False)
        for info in (held,named):
            _info(info,device=os.fstat(root).st_dev)
            if info.st_size!=0 or not _same(info,self._lock_identity):raise StoreBlocked()
        fresh=_walk(self.root.parent)
        try:
            actual_parent=os.fstat(fresh);held_parent=os.fstat(parent)
            actual_root=os.stat(self.root.name,dir_fd=parent,follow_symlinks=False);held_root=os.fstat(root)
            for info in (actual_parent,held_parent,actual_root,held_root):_info(info,directory=True,device=held_root.st_dev)
            if not _same(actual_parent,held_parent) or not _same(actual_root,held_root):raise StoreBlocked()
            for pending,directory,name in self._published:
                folder=self._directory(root,directory)
                try:
                    held=next(os.fstat(fd) for owned,fd,_ in self._pending if owned==pending)
                    named=os.stat(name,dir_fd=folder,follow_symlinks=False)
                    _info(held,device=held_root.st_dev);_info(named,device=held_root.st_dev)
                    if not _same(held,named):raise StoreBlocked()
                finally:os.close(folder)
        finally:os.close(fresh)

    def _owned(self,root,name,links=1):
        for owned,fd,admitted in self._pending:
            if owned==name:
                if admitted is None:raise StoreBlocked()
                held=os.fstat(fd);named=os.stat(name,dir_fd=root,follow_symlinks=False)
                for info in (held,named):
                    _info(info,device=os.fstat(root).st_dev,links=links)
                    if not _same(info,admitted):raise StoreBlocked()
                return held
        raise StoreBlocked()

    def _write(self,root,name,data,role):
        # Register ownership before an after-create hook can fail or rename it.
        def create():
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=root)
            # Retain the fd even if its first identity check fails.
            self._pending.append((name,fd,None))
            self._pending[-1]=(name,fd,os.fstat(fd))
            return fd
        fd=_call('create:pending-'+role,create)
        self._owned(root,name)
        offset=0
        while offset<len(data):
            count=_call('write:'+role,os.write,fd,data[offset:])
            if count<=0:raise StoreNotCommitted()
            offset+=count
        _call('fsync:pending-'+role,os.fsync,fd)
        self._owned(root,name)
        value=self._read(root,'',name,4096 if role=='head' else 8*1024*1024)
        self._owned(root,name)
        if canonical(value)+b'\n'!=data:raise StoreNotCommitted()

    def _object(self,root,directory,value,key,token,slot):
        name=value[key]+'.json';data=canonical(value)+b'\n'
        if len(data)>(16384 if slot=='commit' else 8*1024*1024):raise StoreNotCommitted()
        folder=self._directory(root,directory)
        try:
            try:os.stat(name,dir_fd=folder,follow_symlinks=False)
            except FileNotFoundError:pass
            else:
                if canonical(self._read(root,directory,name))+b'\n'!=data:raise StoreBlocked()
                existing=os.open(name,FILE_FLAGS,dir_fd=folder)
                try:
                    _info(os.fstat(existing),device=os.fstat(root).st_dev)
                    _call('fsync:existing-object-'+slot,os.fsync,existing)
                finally:os.close(existing)
                _call('fsync:existing-directory-'+slot,os.fsync,folder)
                _call('fsync:existing-root-'+slot,os.fsync,root)
                return
            pending='.pending-'+token+'-'+slot;self._write(root,pending,data,slot)
            def link_owned():
                self._owned(root,pending)
                os.link(pending,name,src_dir_fd=root,dst_dir_fd=folder,follow_symlinks=False)
            _call('link:'+slot,link_owned)
            def unlink_owned():
                held=self._owned(root,pending,2)
                final=os.stat(name,dir_fd=folder,follow_symlinks=False)
                _info(final,device=os.fstat(root).st_dev,links=2)
                if not _same(held,final):raise StoreBlocked()
                os.unlink(pending,dir_fd=root)
            _call('unlink:'+slot,unlink_owned)
            final=os.stat(name,dir_fd=folder,follow_symlinks=False)
            _info(final,device=os.fstat(root).st_dev)
            held=next(os.fstat(fd) for owned,fd,_ in self._pending if owned==pending)
            _info(held,device=os.fstat(root).st_dev)
            if not _same(held,final):raise StoreBlocked()
            self._published.append((pending,directory,name))
            _call('fsync:object-directory-'+slot,os.fsync,folder);_call('fsync:object-root-'+slot,os.fsync,root)
        finally:os.close(folder)

    def _cleanup(self,root):
        complete=True
        for name,fd,admitted in self._pending:
            try:
                # Recheck inside the mutation seam, retaining the original fd.
                def unlink_owned():
                    self._owned(root,name)
                    os.unlink(name,dir_fd=root)
                os.stat(name,dir_fd=root,follow_symlinks=False)
                _call('unlink:owned-partial',unlink_owned)
            except FileNotFoundError:pass
            except (OSError,StoreError):complete=False
        return complete

    def _publish(self,root,parent,proposal,expected,token,loaded):
        envelope=proposal if proposal.get('schema')=='trasporto-s07-fixture-hard-accept-proposal-v1' else None
        selected=proposal['legacy_proposal'] if envelope is not None else proposal
        event=selected['event'];reg=selected['registry'];permit=selected['permit']
        record={'schema':2,'registry_id':reg['registry_id'],'sequence':event['sequence'],'epoch':event['state']['epoch'],
                'predecessor_commit_digest':expected['commit_digest'],'predecessor_snapshot_digest':expected['snapshot_digest'],
                'snapshot_digest':reg['registry_digest'],'event_hash':event['event_hash'],
                'permit_digest':permit['permit_digest'] if permit else None,'operation_token':token,'proposal_digest':proposal['proposal_digest']}
        if envelope is not None:record['s07_envelope_digest']=envelope['proposal_digest']
        record['receipt']=_receipt(record);_seal(record,'commit_digest')
        marker=_seal({'schema':2,'registry_id':reg['registry_id'],'commit_digest':record['commit_digest']},'marker_digest')
        replaced=False;durable=False;replace_started=False
        try:
            # All size/type preflights precede writes; the marker stays unchanged
            # until every referenced object has been written and made durable.
            objects=[(record,'commit'),(reg,'snapshot')]
            if envelope is not None:objects.append((envelope,'envelope'))
            if permit is not None:objects.append((permit,'permit'))
            for value,slot in objects:
                a._bounded(value)
                if len(canonical(value))+1>(16384 if slot=='commit' else 8*1024*1024):raise StoreNotCommitted()
            if envelope is not None:
                # Lazily add the new namespace so existing legacy stores remain
                # readable without any migration or mutation during reads.
                try:_call('create:envelopes',os.mkdir,'envelopes',0o700,dir_fd=root)
                except FileExistsError:pass
                folder=self._directory(root,'envelopes')
                try:_call('fsync:envelopes',os.fsync,folder)
                finally:os.close(folder)
                _call('fsync:envelopes-root',os.fsync,root)
                self._object(root,'envelopes',envelope,'proposal_digest',token,'envelope')
            if permit:self._object(root,'permits',permit,'permit_digest',token,'permit')
            self._object(root,'snapshots',reg,'registry_digest',token,'snapshot')
            self._object(root,'commits',record,'commit_digest',token,'commit')
            pending='.pending-'+token+'-head';self._write(root,pending,canonical(marker)+b'\n','head')
            _boundary('before:replace:head')
            if loaded:
                if canonical(self._read(root,'','authoritative-head',4096))!=canonical(loaded['marker']):raise HeadConflict()
            else:
                try:os.stat('authoritative-head',dir_fd=root,follow_symlinks=False)
                except FileNotFoundError:pass
                else:raise HeadConflict()
            self._identity(root,parent)
            self._owned(root,pending)
            replace_started=True;self._outcome[0]='unknown'
            os.replace(pending,'authoritative-head',src_dir_fd=root,dst_dir_fd=root);replaced=True
            _boundary('after:replace:head')
            _call('fsync:committed-root',os.fsync,root);durable=True
            self._outcome[0]='committed_unacknowledged'
            complete=self._load(root)
            if canonical(complete['marker'])!=canonical(marker) or complete['records'][-1]['receipt']!=record['receipt']:raise StoreCommitUnacknowledged()
            _boundary('before:ACK');receipt=record['receipt'];_boundary('after:ACK');return receipt
        except BaseException as exc:
            if isinstance(exc,(KeyboardInterrupt,SystemExit)):raise
            if replace_started and not durable:raise StoreDurabilityUnknown() from None
            if replaced:raise StoreCommitUnacknowledged() from None
            if isinstance(exc,StoreError):raise
            raise StoreNotCommitted() from None
        finally:
            if not self._cleanup(root):
                if replace_started:raise StoreDurabilityUnknown() from None
                raise StoreBlocked() from None

    def initialize(self,genesis_proposal,*,operation_token):
        try:
            verify_proposal(genesis_proposal);ids([operation_token],1)
            if genesis_proposal['predecessor'] is not None:raise StoreNotCommitted()
            with self._session(create=True) as (root,parent):
                self._identity(root,parent)
                a._bounded(genesis_proposal);candidate=copy.deepcopy(genesis_proposal)
                verify_proposal(candidate)
                if candidate['predecessor'] is not None or len(candidate['registry']['events'])!=1:raise StoreNotCommitted()
                return self._publish(root,parent,candidate,{'commit_digest':a.ZERO_HASH,'snapshot_digest':a.ZERO_HASH},operation_token,None)
        except StoreError:raise
        except (SafeError,OSError):raise StoreNotCommitted() from None

    def read(self,*,trusted_checkpoint):
        return self._read_state(trusted_checkpoint=trusted_checkpoint,current=False)

    def read_current(self):
        """Marker-selected local content only; this does not authenticate a peer."""
        return self._read_state(trusted_checkpoint=None,current=True)

    def _read_state(self,*,trusted_checkpoint,current):
        try:
            with self._session() as (root,parent):
                self._outcome[0]='unknown'
                loaded=self._load(root)
                if not current and not a._checkpoint(loaded['registry'],trusted_checkpoint):raise StoreBlocked()
                try:loaded=self._barrier(root,loaded)
                except (SafeError,OSError):raise StoreDurabilityUnknown() from None
                self._identity(root,parent)
                result={'schema':2,'head':loaded['head'],'registry':loaded['registry'],'active_permit':loaded['permit'],
                        'receipt':loaded['records'][-1]['receipt'],**LIMITS}
                if current:
                    reg=loaded['registry'];event=reg['events'][-1]
                    result.update(checkpoint={'registry_id':reg['registry_id'],'epoch':event['state']['epoch'],
                        'sequence':len(reg['events']),'head_hash':event['event_hash'],'snapshot_digest':reg['registry_digest']},
                        current_snapshot_trusted=False)
                return result
        except StoreError as exc:
            if exc.commit_outcome=='not_committed':raise type(exc)(outcome='unknown') from None
            raise
        except (SafeError,OSError):raise StoreBlocked(outcome='unknown') from None

    def commit(self,proposal,*,expected_head,operation_token):
        try:
            a._bounded(expected_head);a._fields(expected_head,('commit_digest','snapshot_digest'))
            for value in expected_head.values():a._hash(value)
            ids([operation_token],1)
            with self._session() as (root,parent):
                loaded=self._load(root)
                found=loaded['tokens'].get(operation_token)
                try:
                    a._bounded(proposal);proposal=copy.deepcopy(proposal)
                    verify_proposal(proposal,s07_context=self._s07_context(proposal))
                except SafeError:
                    if found:raise TokenConflict() from None
                    raise StoreNotCommitted() from None
                if found:
                    predecessor={'commit_digest':found['predecessor_commit_digest'],'snapshot_digest':found['predecessor_snapshot_digest']}
                    if found['proposal_digest']!=proposal['proposal_digest'] or predecessor!=expected_head:raise TokenConflict()
                    self._outcome[0]='unknown'
                    try:loaded=self._barrier(root,loaded)
                    except (SafeError,OSError):raise StoreDurabilityUnknown() from None
                    self._identity(root,parent)
                    self._outcome[0]='committed_unacknowledged'
                    return loaded['tokens'][operation_token]['receipt']
                if loaded['head']!=expected_head:raise HeadConflict()
                selected=proposal['legacy_proposal'] if proposal.get('schema')=='trasporto-s07-fixture-hard-accept-proposal-v1' else proposal
                if selected['predecessor'] is None or selected['predecessor']['registry_digest']!=expected_head['snapshot_digest']:
                    raise HeadConflict()
                return self._publish(root,parent,proposal,expected_head,operation_token,loaded)
        except StoreError:raise
        except (SafeError,OSError):raise StoreNotCommitted() from None

def commit_event(store,proposal,*,expected_head,operation_token):
    return store.commit(proposal,expected_head=expected_head,operation_token=operation_token)
