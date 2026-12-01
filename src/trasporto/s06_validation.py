"""Fixed S06 currentness protocol; no caller-selected code or authority issuer.

The original complete verifiers run unchanged. The only interactive requests
are the next constructor-owned observation, in the original authentication/read
order. One foreground watchdog thread owns/reaps the fixed child and is joined
on every exit. A blocked trusted reader itself is not a callback sandbox.
"""
import fcntl
import os
import sys
import time
import threading
import stat
import json
import select
from contextlib import contextmanager
import tempfile
from pathlib import Path
from .integrity import (SafeError, canonical, digest, json_copy, fields, read_json,
                        exclusive_json, safe_path, contains, bytes_digest, _deadline_check,
                        iter_deadline)


_STAGES=('freeze','guard','identity','writers','environment-current','environment-freeze')
_LEAVES={'request.json','request.ready','stdout','abort','complete.ok'}|{stage+suffix+ready for stage in _STAGES for suffix in ('.need','.reply','.ok') for ready in ('',)}


def _directory_identity(info):return (info.st_dev,info.st_ino,info.st_uid,stat.S_IFMT(info.st_mode),None)


@contextmanager
def _protocol_directory(root, expected, deadline, *, _owned_close=False):
    root=safe_path(root,_deadline=deadline);info=root.lstat();_deadline_check(deadline)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or _directory_identity(info)!=expected:raise SafeError('path-unsafe')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        opened=os.fstat(fd);_deadline_check(deadline)
        if _directory_identity(opened)!=expected or opened.st_mode!=info.st_mode:raise SafeError('source-drift')
        yield fd,root
        _deadline_check(deadline);after=os.fstat(fd)
        actual=safe_path(root,_deadline=deadline).lstat();_deadline_check(deadline)
        if _directory_identity(after)!=expected or _directory_identity(actual)!=expected or actual.st_mode!=info.st_mode or after.st_mode!=info.st_mode:raise SafeError('source-drift')
    finally:
        if _owned_close:
            try:final=os.fstat(fd)
            except OSError:raise SafeError('backend-cleanup-unknown') from None
            if _directory_identity(final)!=expected or final.st_mode!=info.st_mode:raise SafeError('backend-cleanup-unknown')
        os.close(fd)


def _protocol_bytes(path, max_bytes, deadline=None, *, _directory=None, _expected_identity=None, _preflight=None):
    """Only regular exclusive protocol files, no path-based open fallback."""
    _deadline_check(deadline)
    if _directory is None:
        path=safe_path(path,_deadline=deadline);leaf=path;options={};before=path.lstat()
    else:
        fd,parent=_directory;path=Path(path)
        if path.parent!=parent or path.name not in _LEAVES or path.name in ('.','..') or '/' in path.name:raise SafeError('path-unsafe')
        leaf=path.name;options={'dir_fd':fd};before=os.stat(leaf,follow_symlinks=False,**options)
    _deadline_check(deadline)
    def descriptor(info):return (info.st_dev,info.st_ino,info.st_uid,info.st_mode,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
    if not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid() or before.st_nlink!=1 or before.st_mode&0o077:raise SafeError('path-unsafe')
    if before.st_size>max_bytes:raise SafeError('budget-exceeded')
    if _expected_identity is not None and (before.st_dev,before.st_ino,before.st_uid,stat.S_IFMT(before.st_mode),before.st_nlink)!=_expected_identity:raise SafeError('source-drift')
    fd=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,**options)
    try:
        opened=os.fstat(fd);_deadline_check(deadline)
        if descriptor(opened)!=descriptor(before):raise SafeError('source-drift')
        chunks=[];total=0
        while True:
            _deadline_check(deadline);chunk=os.read(fd,min(65536,max_bytes-total+1));_deadline_check(deadline)
            if not chunk:break
            total+=len(chunk)
            if total>max_bytes:raise SafeError('budget-exceeded')
            if _preflight is not None:
                if type(_preflight) is not _JsonAllocation:raise SafeError('capability-unaccepted')
                _preflight.feed(chunk)
            chunks.append(chunk)
        after=os.fstat(fd);_deadline_check(deadline)
        if descriptor(after)!=descriptor(opened) or descriptor(os.stat(leaf,follow_symlinks=False,**options))!=descriptor(after) or total!=before.st_size:raise SafeError('source-drift')
        _deadline_check(deadline);value=b''.join(chunks);_deadline_check(deadline);return value
    finally:os.close(fd)


class _IncompleteFrame(SafeError):
    pass


def _decode_protocol_json(data,deadline):
    def pairs(items):
        result={}
        for key,value in iter_deadline(items,deadline):
            if key in result:raise SafeError('duplicate JSON field')
            result[key]=value
        return result
    try:
        value=json.loads(data,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(SafeError('nonfinite JSON value')))
        _deadline_check(deadline);return value
    except (ValueError,UnicodeError) as exc:
        if isinstance(exc,SafeError):raise
        raise SafeError('cannot read valid JSON document') from None


def _protocol_json(path,max_bytes=8*1024*1024,*,_deadline=None):
    return _decode_protocol_json(_protocol_bytes(path,max_bytes,_deadline),_deadline)


def _frame_json(path,max_bytes,deadline,*,_directory=None,_allow_partial=False,_expected_identity=None):
    try:data=_protocol_bytes(path,max_bytes,deadline,_directory=_directory,_expected_identity=_expected_identity)
    except SafeError as exc:
        if _allow_partial and str(exc)=='source-drift':
            _deadline_check(deadline)
            info=Path(path).lstat() if _directory is None else os.stat(Path(path).name,dir_fd=_directory[0],follow_symlinks=False)
            actual=(info.st_dev,info.st_ino,info.st_uid,stat.S_IFMT(info.st_mode),info.st_nlink)
            if _expected_identity is None or actual==_expected_identity:raise _IncompleteFrame('incomplete-frame') from None
        raise
    if not data.endswith(b'\n'):raise _IncompleteFrame('incomplete-frame')
    if data.count(b'\n')!=1:raise SafeError('backend-refused')
    value=_decode_protocol_json(data,deadline)
    if canonical(value,_deadline=deadline)+b'\n'!=data:raise SafeError('backend-refused')
    return value,{'bytes':len(data),'sha256':bytes_digest(data,_deadline=deadline)}


def _protocol_metadata(path,limit,deadline,*,_directory=None):
    value=_protocol_bytes(path,limit,deadline,_directory=_directory)
    return {'bytes':len(value),'sha256':bytes_digest(value,_deadline=deadline)}


def _caps(selected, *, deadline, capture_policy=None, restore_budget=None):
    from .relocation import validate, _node
    from .layers import _resolve
    from . import capture
    from .restore import _native_budgets
    validate('Budget', selected, _deadline=deadline)
    choices = []
    if capture_policy is not None:
        value = capture_policy['budgets']
        _node(_resolve(capture._DEFS['Budget'], domain='capture', deadline=deadline), value, deadline=deadline)
        choices.append(value)
    if restore_budget is not None:
        choices.append(_native_budgets(restore_budget, deadline=deadline))
    if not choices:
        raise SafeError('invalid-schema')
    result = json_copy(choices[0], _deadline=deadline)
    for other in iter_deadline(choices[1:], deadline):
        for key in iter_deadline(result, deadline):
            result[key] = min(result[key], other[key])
    for native, local in iter_deadline((('deadline_seconds', 'total_seconds'), ('max_memory_bytes', 'max_memory_bytes'), ('max_scratch_bytes', 'max_scratch_bytes'), ('max_entries', 'max_items'), ('max_depth', 'max_depth'), ('max_artifact_bytes', 'max_output_bytes'), ('max_command_bytes', 'max_log_bytes'), ('max_source_bytes', 'max_total_input_bytes')), deadline):
        result[native] = min(result[native], selected[local])
    result['deadline_seconds']=min(result['deadline_seconds'],selected['command_seconds'],restore_budget['command_seconds'] if restore_budget is not None else result['deadline_seconds'])
    return result


def _verification_parent(protected, deadline):
    """OS/constructor-selected parent only; never any selected data namespace."""
    import stat
    parent=safe_path(Path(tempfile.gettempdir()).resolve(),_deadline=deadline)
    info=parent.lstat();_deadline_check(deadline)
    if not stat.S_ISDIR(info.st_mode) or not ((info.st_uid==os.getuid() and not info.st_mode&0o077) or (info.st_uid==0 and info.st_mode&stat.S_ISVTX)):
        raise SafeError('path-unsafe')
    if any(contains(p,parent,_deadline=deadline) for p in iter_deadline(protected,deadline)):
        raise SafeError('path-unsafe')
    return parent


def _fixed_identity(deadline):
    from .transport import _metadata, OwnedTree
    from . import capture, authority, authority_events, evidence, operator, restore, layers, integrity
    paths = [Path(sys.executable).resolve(), Path(__file__).resolve()]
    paths += [Path(module.__file__).resolve() for module in (capture, authority, authority_events, evidence, operator, restore, layers, integrity)]
    return {str(p): (OwnedTree.identity(p), _metadata(p, 128 * 1024 * 1024, deadline=deadline)) for p in iter_deadline(paths, deadline)}


# Fixed paired transport only. Allocation preflight never authenticates JSON.
class _JsonAllocation:
    def __init__(self,ledger,limit):
        self.ledger=ledger;self.limit=limit;self.bytes=0;self.stack=[];self.string=False;self.escape=False;self.scalar=False
    def feed(self,data):
        ledger=self.ledger;d=ledger.deadline;_deadline_check(d)
        if self.bytes+len(data)>self.limit:raise SafeError('budget-exceeded')
        ledger.charge_bytes(len(data));self.bytes+=len(data)
        for value in data:
            _deadline_check(d)
            if self.string:
                if self.escape:self.escape=False
                elif value==92:self.escape=True
                elif value==34:self.string=False
                continue
            if value in (9,10,13,32):self.scalar=False;continue
            if value==34:
                if not self.stack or self.stack[-1][0]!='object' or not self.stack[-1][1]:ledger.charge_node(len(self.stack))
                self.string=True;self.scalar=False
            elif value in (123,91):
                ledger.charge_node(len(self.stack))
                if len(self.stack)>ledger.depth_limit:raise SafeError('budget-exceeded')
                self.stack.append(['object' if value==123 else 'array',value==123]);self.scalar=False
            elif value in (125,93):
                if not self.stack or self.stack[-1][0]!=('object' if value==125 else 'array'):raise SafeError('backend-refused')
                self.stack.pop();self.scalar=False
            elif value==58:
                if self.stack and self.stack[-1][0]=='object':self.stack[-1][1]=False
                self.scalar=False
            elif value==44:
                if self.stack and self.stack[-1][0]=='object':self.stack[-1][1]=True
                self.scalar=False
            elif not self.scalar:ledger.charge_node(len(self.stack));self.scalar=True
        _deadline_check(d)
    def finish(self):
        _deadline_check(self.ledger.deadline)
        if self.string or self.stack:raise SafeError('backend-refused')


_IPC_CAP_NAMES=('max_memory_bytes','max_scratch_bytes','max_entries','max_depth','max_source_bytes','max_artifact_bytes','max_command_bytes','max_document_bytes')
_IPC_STAGES=('freeze','guard','identity','writers','environment-current','environment-freeze')
_IPC_CHILD_SEQUENCE=tuple((stage,kind) for stage in _IPC_STAGES for kind in ('need','ok'))+(('complete','ok'),)
_IPC_STDOUT_BYTES=len(canonical({'ok':True,'request_digests':['0'*64,'0'*64]}))+1


def _ipc_cap_values(selected,native):
    values=tuple(native[n] if n!='max_document_bytes' else selected[n] for n in _IPC_CAP_NAMES)
    if any(type(v) is not int or not 1<=v<=2**63-1 for v in values) or values[3]>256 or values[-1]>8*1024*1024:raise SafeError('invalid-schema')
    return values


class _PipeLedger:
    def configure(self,values):
        if len(values)!=8 or any(type(v) is not int or not 1<=v<=2**63-1 for v in values) or values[3]>256 or values[-1]>8*1024*1024:raise SafeError('invalid-schema')
        self.values=tuple(values);memory,scratch,items,depth,source,artifact,command,document=values
        self.byte_limit=min(source,scratch,command);self.item_limit=items;self.depth_limit=depth
        self.frame_limit=min(8*1024*1024,memory//4,scratch,source,artifact,command,document)
        if self.frame_limit<1:raise SafeError('budget-exceeded')
        self.buffer=bytearray();self.frames=[];self.scanner=None;self.eof=False;self.accepted=self.sent=self.complete_frames=0
    def total_bytes(self):return self.bytes
    def total_items(self):return self.items
    def charge_bytes(self,count):
        _deadline_check(self.deadline)
        if self.total_bytes()+count>self.byte_limit:raise SafeError('budget-exceeded')
        self.bytes+=count
    def charge_node(self,depth=0):
        _deadline_check(self.deadline)
        if depth>self.depth_limit or self.total_items()+1>self.item_limit:raise SafeError('budget-exceeded')
        self.items+=1
    def _descriptor(self,fd):
        info=os.fstat(fd)
        return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,
                fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE)
    def _check_fd(self,fd):
        _deadline_check(self.deadline)
        try:actual=self._descriptor(fd)
        except OSError:raise SafeError('backend-cleanup-unknown') from None
        if actual!=self.identities[fd] or os.get_blocking(fd):raise SafeError('backend-cleanup-unknown')
    def _write_all(self,fd,data):
        d=self.deadline;offset=0
        while offset<len(data):
            _deadline_check(d);self._check_fd(fd)
            try:count=os.write(fd,memoryview(data)[offset:])
            except BlockingIOError:
                select.select([], [fd], [], min(.005,max(0,d-time.monotonic())));_deadline_check(d);continue
            except OSError:raise SafeError('backend-refused') from None
            _deadline_check(d);self._check_fd(fd)
            if count<=0:raise SafeError('backend-refused')
            offset+=count
    def _feed(self,data):
        # At most the current message plus ONE next fixed message. No early
        # decode/authentication of coalesced next-frame bytes.
        start=0
        for index,value in enumerate(data):
            _deadline_check(self.deadline)
            if value!=10:continue
            if len(self.frames)>=2:raise SafeError('backend-refused')
            segment=data[start:index+1]
            if self.scanner is None:self.scanner=_JsonAllocation(self,self.frame_limit)
            self.scanner.feed(segment);self.scanner.finish()
            self.buffer.extend(segment);self.frames.append(bytes(self.buffer));self.buffer.clear();self.scanner=None
            self.complete_frames+=1
            if self.complete_frames>self.receive_count:raise SafeError('backend-refused')
            start=index+1
        if start<len(data):
            if len(self.frames)>=2:raise SafeError('backend-refused')
            segment=data[start:]
            if self.scanner is None:self.scanner=_JsonAllocation(self,self.frame_limit)
            self.scanner.feed(segment);self.buffer.extend(segment)
    def _read_frame(self,fd,proof=None):
        d=self.deadline
        while not self.frames:
            _deadline_check(d);self._check_fd(fd)
            remaining=min(self.frame_limit-len(self.buffer),self.byte_limit-self.total_bytes())
            if remaining<1:raise SafeError('budget-exceeded')
            try:data=os.read(fd,min(65536,remaining))
            except BlockingIOError:
                if proof is not None:
                    if type(proof) is not _CurrentSnapshot:raise SafeError('capability-unaccepted')
                    proof._known_nodes(full=False)
                select.select([fd],[],[],min(.005,max(0,d-time.monotonic())));_deadline_check(d);continue
            except OSError:raise SafeError('backend-refused') from None
            _deadline_check(d);self._check_fd(fd)
            if not data:self.eof=True;raise SafeError('backend-refused')
            self._feed(data)
        _deadline_check(d);return self.frames.pop(0)
    def _eof(self,fd):
        d=self.deadline
        if self.frames or self.buffer:raise SafeError('backend-refused')
        while True:
            _deadline_check(d);self._check_fd(fd)
            try:data=os.read(fd,1) # reserved refusal-only sentinel, never accepted
            except BlockingIOError:
                select.select([fd],[],[],min(.005,max(0,d-time.monotonic())));_deadline_check(d);continue
            except OSError:raise SafeError('backend-refused') from None
            _deadline_check(d);self._check_fd(fd)
            if data:raise SafeError('backend-refused')
            self.eof=True;return
    def _decode(self,data):
        d=self.deadline;_deadline_check(d)
        if not data.endswith(b'\n') or data.count(b'\n')!=1:raise SafeError('backend-refused')
        value=_decode_protocol_json(data,d)
        if canonical(value,_deadline=d)+b'\n'!=data:raise SafeError('backend-refused')
        fields(value,('schema','request_digest','phase','stage','kind','value'))
        if value['schema']!='trasporto-s06-current-message-v1':raise SafeError('backend-refused')
        return value


class _TickChannel(_PipeLedger):
    """Sole paired frame transport: exact constructor-owned stdin0/stderr2."""
    def __init__(self,pair):
        self.pair=pair;self.deadline=pair.deadline;_deadline_check(self.deadline)
        self.configure(_ipc_cap_values(pair.selected,pair.caps));self.receive_count=26
        self.bytes=self.items=0;self.identities={};self.closed=set();self.launched=False
        # Header9 values/container, plus exact final stdout5 values/container.
        self.charge_bytes(66+_IPC_STDOUT_BYTES);self.charge_node_count(14)
        if pair.rounds and pair.rounds[0].request_file_bytes>self.frame_limit:raise SafeError('budget-exceeded')
        try:
            self.read,self.child_write=os.pipe()
            for fd in (self.read,self.child_write):self._pin(fd)
            self.child_read,self.write=os.pipe()
            for fd in (self.child_read,self.write):self._pin(fd)
            import struct
            self._write_all(self.write,struct.pack('!8Q',*self.values))
        except BaseException:
            self.close();raise
    def total_bytes(self):return self.pair.bytes
    def total_items(self):return self.pair.items
    def charge_bytes(self,count):
        _deadline_check(self.deadline)
        if self.pair.bytes+count>self.byte_limit:raise SafeError('budget-exceeded')
        self.pair.bytes+=count;self.bytes+=count
    def charge_node(self,depth=0):
        _deadline_check(self.deadline)
        if depth>self.depth_limit or self.pair.items+1>self.item_limit:raise SafeError('budget-exceeded')
        self.pair.items+=1;self.items+=1
    def charge_node_count(self,count):
        for _ in iter_deadline(range(count),self.deadline):self.charge_node()
    def check_totals(self):
        _deadline_check(self.deadline)
        if self.pair.bytes>self.byte_limit or self.pair.items>self.item_limit:raise SafeError('budget-exceeded')
    def _pin(self,fd):
        info=os.fstat(fd);self.identities[fd]=self._descriptor(fd)
        if not stat.S_ISFIFO(info.st_mode) or not info.st_ino:raise SafeError('capability-unaccepted')
        os.set_inheritable(fd,False);os.set_blocking(fd,False)
    def streams(self):
        if self.launched:raise SafeError('capability-unaccepted')
        self._check_fd(self.child_read);self._check_fd(self.child_write)
        if os.get_inheritable(self.child_read) or os.get_inheritable(self.child_write):raise SafeError('capability-unaccepted')
        return self.child_read,self.child_write
    def _close(self,fd):
        if fd in self.closed:return
        if self._descriptor(fd)!=self.identities[fd]:raise SafeError('backend-cleanup-unknown')
        os.close(fd);self.closed.add(fd)
    def started(self):
        if self.launched:raise SafeError('capability-unaccepted')
        self.launched=True;self._close(self.child_read);self._close(self.child_write)
    def send(self,proof,message,data):
        self.check_totals();index=self.sent
        if index>=12 or self.pair.rounds.index(proof)!=index//6 or (message['stage'],message['kind'])!=(_IPC_STAGES[index%6],'reply') or message['request_digest']!=proof.request_digest or message['phase']!=proof.phase:raise SafeError('backend-refused')
        if len(data)>self.frame_limit:raise SafeError('budget-exceeded')
        self._write_all(self.write,data);self.sent+=1
        if self.sent==12:self._close(self.write) # TRUE EOF before final success
    def receive(self,proof,stage,kind):
        index=self.accepted
        if index>=26 or self.pair.rounds.index(proof)!=index//13 or (stage,kind)!=_IPC_CHILD_SEQUENCE[index%13]:raise SafeError('backend-refused')
        data=self._read_frame(self.read,proof)
        proof._known_nodes() # actual full persistent bytes BEFORE acceptance
        message=self._decode(data)
        if (message['request_digest'],message['phase'],message['stage'],message['kind'])!=(proof.request_digest,proof.phase,stage,kind) or kind=='need' and message['value'] is not None:raise SafeError('backend-refused')
        self.accepted+=1;return message
    def finish(self):
        if (self.sent,self.accepted,self.complete_frames)!=(12,26,26):raise SafeError('backend-refused')
        self._eof(self.read)
    def abort(self):
        # Closing both exact-owned endpoints wakes a child blocked on either
        # read or backpressure; it cannot continue awaiting a refused reader.
        for fd in (self.write,self.read):self._close(fd)
    def close(self):
        unknown=False
        for fd in self.identities:
            try:self._close(fd)
            except (OSError,SafeError):unknown=True
        if unknown:raise SafeError('backend-cleanup-unknown')


class _ChildTickChannel(_PipeLedger):
    def __init__(self,deadline):
        self.deadline=deadline;self.identities={};self.receive_count=12;self.current=None
        for fd in (0,2):
            info=os.fstat(fd);_deadline_check(deadline)
            if not stat.S_ISFIFO(info.st_mode) or os.get_blocking(fd):raise SafeError('capability-unaccepted')
            self.identities[fd]=self._descriptor(fd)
        header=bytearray()
        while len(header)<64:
            _deadline_check(deadline);self._check_fd(0)
            try:data=os.read(0,64-len(header))
            except BlockingIOError:
                select.select([0],[],[],min(.005,max(0,deadline-time.monotonic())));_deadline_check(deadline);continue
            if not data:raise SafeError('backend-refused')
            _deadline_check(deadline);header.extend(data)
        import struct
        self.configure(struct.unpack('!8Q',header));self.bytes=66+_IPC_STDOUT_BYTES;self.items=14
        if self.bytes>self.byte_limit or self.items>self.item_limit:raise SafeError('budget-exceeded')
    def request(self,path):
        allocation=_JsonAllocation(self,self.frame_limit)
        data=_protocol_bytes(path,self.frame_limit,self.deadline,_preflight=allocation);allocation.finish()
        request=_decode_protocol_json(data,self.deadline)
        fields(request,('binding','checkpoint','head','current','now','phase','policy','deadline','pair','allocation_inputs'))
        fields(request['allocation_inputs'],('selected_budget','restore_budget'))
        if request['deadline']!=self.deadline:raise SafeError('binding-mismatch')
        from . import capture
        capture.validate('Policy',request['policy']);_deadline_check(self.deadline)
        selected=request['allocation_inputs']['selected_budget'];restore_budget=request['allocation_inputs']['restore_budget']
        native=_caps(selected,deadline=self.deadline,capture_policy=request['policy'],restore_budget=restore_budget)
        if _ipc_cap_values(selected,native)!=self.values:raise SafeError('binding-mismatch')
        return request
    def bind(self,request):
        self.current=request;self.request_digest=digest(request,_deadline=self.deadline)
    def send(self,message):
        d=self.deadline;index=self.sent
        if self.current is None or index>=26 or self.current['pair']['round']!=index//13 or (message['stage'],message['kind'])!=_IPC_CHILD_SEQUENCE[index%13] or message['request_digest']!=self.request_digest or message['phase']!=self.current['phase']:raise SafeError('backend-refused')
        data=canonical(message,_deadline=d)+b'\n';allocation=_JsonAllocation(self,self.frame_limit);allocation.feed(data);allocation.finish()
        self._write_all(2,data);self.sent+=1
    def receive(self,stage):
        index=self.accepted
        if index>=12 or self.current['pair']['round']!=index//6 or stage!=_IPC_STAGES[index%6]:raise SafeError('backend-refused')
        data=self._read_frame(0);message=self._decode(data)
        if (message['request_digest'],message['phase'],message['stage'],message['kind'])!=(self.request_digest,self.current['phase'],stage,'reply'):raise SafeError('backend-refused')
        self.accepted+=1
        if self.accepted==12:self._eof(0)
        return message['value']
    def finish(self):
        if (self.sent,self.accepted,self.complete_frames,self.eof)!=(26,12,12,True):raise SafeError('backend-refused')


class _CurrentPair:
    """Exactly two fresh fixed rounds owned by one pre/post-fault tick."""
    def __init__(self, phase, binding, deadline):
        if type(phase) is not str or not 1<=len(phase)<=128:raise SafeError('invalid-schema')
        self.phase,self.binding,self.deadline=phase,binding,deadline
        self.nonce=os.urandom(16).hex();self.rounds=[];self.tree=self.thread=None;self.failure=None
        self.bytes=self.items=0;self.accounted=set();self.channel=None

    def account(self,path,value,selected,native,*,_encoded=None):
        if path in self.accounted:return
        d=self.deadline;data=canonical(value,_deadline=d) if _encoded is None else _encoded
        total=self.bytes+len(data)+1;count=self.items;stack=[(value,0)]
        while stack:
            _deadline_check(d);item,depth=stack.pop();count+=1
            if depth>min(selected['max_depth'],native['max_depth']) or count>min(selected['max_items'],native['max_entries']):raise SafeError('budget-exceeded')
            if type(item) is dict:stack.extend((v,depth+1) for v in iter_deadline(item.values(),d))
            elif type(item) is list:stack.extend((v,depth+1) for v in iter_deadline(item,d))
        if total>min(selected['max_total_input_bytes'],native['max_source_bytes'],native['max_scratch_bytes']):raise SafeError('budget-exceeded')
        self.bytes,self.items=total,count;self.accounted.add(path)

    def anchors(self):
        # One actual ancestor/root anchor pass, not a second per-leaf stat
        # pass. Every known leaf is still checked in _known_nodes below.
        d=self.deadline;_deadline_check(d)
        root=safe_path(self.tree.root,_deadline=d)
        if self.tree.identity(self.tree.parent)!=self.tree.parent_identity or self.tree.identity(root)!=self.tree.entries[root]:raise SafeError('source-drift')
        info=root.lstat();_deadline_check(d)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:raise SafeError('path-unsafe')

    def top(self,*,_checked=False):
        _deadline_check(self.deadline)
        if self.tree is None:return
        if not _checked:self.anchors()
        for p in iter_deadline(self.tree.root.iterdir(),self.deadline):
            info=p.lstat();_deadline_check(self.deadline)
            if p.name in ('round-0','round-1'):
                if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:raise SafeError('path-unsafe')
                if self.tree.identity(p)!=self.tree.entries[p]:raise SafeError('source-drift')
                if int(p.name[-1])>=len(self.rounds) and any(iter_deadline(p.iterdir(),self.deadline)):raise SafeError('backend-refused')
            elif p.name in ('stdout','abort'):
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode&0o077:raise SafeError('path-unsafe')
                if info.st_size>self.caps['max_command_bytes']:raise SafeError('budget-exceeded')
                if p not in self.tree.entries:self.tree.register(p)
            else:raise SafeError('backend-refused')

    @contextmanager
    def namespace_pass(self):
        """ONE fresh closed pair-root pass, no descriptors survive this call."""
        d=self.deadline;root=self.tree.root;directories={};identities={};unknown=False
        def parent():
            info=self.tree.parent.lstat();_deadline_check(d)
            if _directory_identity(info)!=self.tree.parent_identity:raise SafeError('source-drift')
        def top(fd):
            count=0;present=set()
            with os.scandir(fd) as scan:
                for entry in iter_deadline(scan,d):
                    count+=1
                    if count>self.caps['max_entries']:raise SafeError('budget-exceeded')
                    name=entry.name;present.add(name);p=root/name;info=entry.stat(follow_symlinks=False);_deadline_check(d)
                    if name in ('round-0','round-1'):
                        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or _directory_identity(info)!=self.tree.entries[p]:raise SafeError('source-drift')
                    elif name in ('stdout','abort'):
                        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode&0o077:raise SafeError('path-unsafe')
                        if info.st_size>self.caps['max_command_bytes']:raise SafeError('budget-exceeded')
                        actual=(info.st_dev,info.st_ino,info.st_uid,stat.S_IFMT(info.st_mode),info.st_nlink)
                        if p not in self.tree.entries:self.tree.register(p)
                        if self.tree.entries[p]!=actual:raise SafeError('source-drift')
                    else:raise SafeError('backend-refused')
            if not {'round-0','round-1'}<=present:raise SafeError('source-drift')
        parent()
        with _protocol_directory(root,self.tree.entries[root],d,_owned_close=True) as anchored:
            rootfd=anchored[0];top(rootfd)
            try:
                for index in iter_deadline(range(2),d):
                    name='round-'+str(index);path=root/name
                    before=os.stat(name,dir_fd=rootfd,follow_symlinks=False);_deadline_check(d)
                    if _directory_identity(before)!=self.tree.entries[path] or before.st_mode&0o077:raise SafeError('source-drift')
                    fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=rootfd)
                    directories[path]=(fd,path);identities[fd]=(self.tree.entries[path],before.st_mode)
                    opened=os.fstat(fd);_deadline_check(d)
                    if _directory_identity(opened)!=self.tree.entries[path] or opened.st_mode!=before.st_mode:raise SafeError('source-drift')
                    if index>=len(self.rounds):
                        with os.scandir(fd) as scan:
                            if any(iter_deadline(scan,d)):raise SafeError('backend-refused')
                yield directories
                # Fresh final closed vectors catch even entries added while
                # another leaf was hashed. No inode/size content cache exists.
                for index in iter_deadline(range(2),d):
                    name='round-'+str(index);path=root/name;fd=directories[path][0];expected,mode=identities[fd]
                    after=os.fstat(fd);actual=os.stat(name,dir_fd=rootfd,follow_symlinks=False);_deadline_check(d)
                    if _directory_identity(after)!=expected or _directory_identity(actual)!=expected or after.st_mode!=mode or actual.st_mode!=mode:raise SafeError('source-drift')
                    names=set()
                    with os.scandir(fd) as scan:
                        for entry in iter_deadline(scan,d):
                            names.add(entry.name)
                            if len(names)>self.caps['max_entries']:raise SafeError('budget-exceeded')
                    if names!=(self.rounds[index].seen if index<len(self.rounds) else set()):raise SafeError('source-drift')
                top(rootfd);parent()
            finally:
                for fd in directories.values():
                    descriptor=fd[0]
                    try:
                        actual=os.fstat(descriptor);expected,mode=identities[descriptor]
                        if _directory_identity(actual)!=expected or actual.st_mode!=mode:unknown=True;continue
                        os.close(descriptor)
                    except (OSError,KeyError):unknown=True
                if unknown:raise SafeError('backend-cleanup-unknown')

    def attach(self, proof, request, data, parent):
        from .transport import OwnedTree
        from .capture_backends import run_bounded
        from .quarantine import _worker_environment
        d=self.deadline;index=len(self.rounds)
        if index>=2 or proof.deadline!=d or proof.binding!=self.binding or not proof.materialization or not proof.environment_followup:raise SafeError('capability-unaccepted')
        if index and (self.rounds[-1].next_stage!=len(self.rounds[-1].sequence) or self.caps!=proof.budgets or self.selected!=proof.selected):raise SafeError('backend-refused')
        if not index:
            self.caps=json_copy(proof.budgets,_deadline=d);self.selected=json_copy(proof.selected,_deadline=d)
            self.tree=OwnedTree(parent,prefix='.trasporto-s06-pair-',deadline=d)
            self.tree.mkdir('round-0');self.tree.mkdir('round-1')
        self.account('request-'+str(index),request,proof.selected,proof.budgets,_encoded=data[:-1])
        if self.channel is not None:self.channel.check_totals()
        proof.tree=self.tree;proof.root=self.tree.root/('round-'+str(index))
        self.tree.write('round-'+str(index)+'/request.json',data)
        self.rounds.append(proof)
        if index==0:
            self.channel=_TickChannel(self)
            program='import sys;sys.path.insert(0,sys.argv[1]);from trasporto.s06_validation import _paired_materialization_snapshot_worker;_paired_materialization_snapshot_worker(sys.argv[2],float(sys.argv[3]),_framed=True)'
            self.argv=[str(Path(sys.executable).resolve()),'-I','-B','-c',program,str(Path(__file__).resolve().parent.parent),str(proof.root/'request.json'),str(d)]
            def supervise():
                try:run_bounded(self.argv,self.tree.root/'stdout',environment=_worker_environment(self.tree.root),cwd=self.tree.root,budgets=self.caps,scratch_root=self.tree.root,owned_ledger=None,deadline=d,_s06_channel=self.channel)
                except BaseException as exc:self.failure=exc
            self.thread=threading.Thread(target=supervise,name='trasporto-s06-current-watchdog');self.thread.start()
        proof.thread=self.thread;proof.argv=self.argv
        self.tree.write('round-'+str(index)+'/request.ready',b'')

    def __enter__(self):return self
    def __exit__(self,kind,value,traceback):
        try:
            try:
                if kind is None:
                    if len(self.rounds)!=2 or any(p.next_stage!=len(p.sequence) for p in self.rounds):raise SafeError('backend-refused')
                    self.thread.join();_deadline_check(self.deadline)
                    if self.failure is not None:raise self.failure
                    self.channel.finish()
                    self.top()
                    for p in self.rounds:p._known_nodes(_prior=False,_checked=True)
                    output=_protocol_json(self.tree.root/'stdout',max_bytes=4096,_deadline=self.deadline)
                    if output!={'ok':True,'request_digests':[p.request_digest for p in self.rounds]}:raise SafeError('backend-refused')
            finally:
                if self.thread is not None:
                    try:
                        if kind is not None and self.channel is not None:self.channel.abort()
                    finally:
                        if self.thread.is_alive() and time.monotonic()<self.deadline:
                            try:self.tree.write('abort',b'')
                            except BaseException:pass
                        self.thread.join()
                if self.tree is not None:
                    if time.monotonic()<self.deadline:
                        self.top()
                        for p in self.rounds:p._known_nodes(_prior=False,_checked=True)
                    try:self.tree.cleanup(deadline=self.deadline)
                    except SafeError as cleanup:
                        if isinstance(value,SafeError) and str(value)=='budget-exceeded' and str(cleanup)=='cleanup-unknown':raise SafeError('budget-exceeded;cleanup-unknown;owned-retained') from cleanup
                        raise
        finally:
            if self.channel is not None:self.channel.close()


class _CurrentSnapshot:
    """One fixed next-observation protocol, never a generic callback executor."""
    def __init__(self, context, binding, phase, policy, *, deadline, budgets,
                 restore_budget=None, materialization=False, protected_roots=(), environment_followup=False, pair=None):
        from . import capture
        if type(context) is not capture.CaptureExecutionContext or type(phase) is not str or not phase or len(phase) > 128:
            raise SafeError('capability-unaccepted')
        self.context, self.binding, self.phase, self.policy = context, binding, phase, policy
        self.deadline = deadline
        self.budgets = _caps(budgets, deadline=deadline, capture_policy=policy, restore_budget=restore_budget)
        self.restore_budget=restore_budget
        self.materialization = materialization
        if environment_followup and not materialization:raise SafeError('capability-unaccepted')
        self.environment_followup=environment_followup
        self.pair=pair
        if pair is not None and type(pair) is not _CurrentPair:raise SafeError('capability-unaccepted')
        self.protected_roots=protected_roots
        self.thread = self.tree = None
        self.seen = set()
        self.failure = None
        self.next_stage = 0
        self.awaited_stage=None
        self.sequence = ('freeze', 'guard', 'identity', 'writers') if materialization else ('freeze',)
        if environment_followup:self.sequence += ('environment-current','environment-freeze')
        if pair is not None:self.sequence += ('complete',)

    def __enter__(self):
        from . import capture
        from .transport import OwnedTree
        from .capture_backends import run_bounded
        from .quarantine import _worker_environment
        from .relocation import _work_bound
        d = self.deadline
        _deadline_check(d)
        if self.binding != self.context.binding:
            raise SafeError('binding-mismatch')
        # Preserve clock/freshness -> current_reader -> complete registry auth
        # -> freeze_observer ordering from CaptureExecutionContext.check_current.
        now = self.context.clock(); _deadline_check(d)
        capture._shape(capture._DEFS['Policy']['properties']['now'], now); _deadline_check(d)
        capture._fresh({'start': self.policy['now'], 'end': self.policy['now']}, self.policy['expires_at'], dict(self.policy, now=now)); _deadline_check(d)
        current = self.context.current_reader(); _deadline_check(d)
        request = {'binding': self.binding, 'checkpoint': self.context.checkpoint,
                   'head': self.context.head, 'current': current, 'now': now,
                   'phase': self.phase, 'policy': self.policy, 'deadline': d}
        if self.pair is not None:
            request['pair']={'nonce':self.pair.nonce,'operation_id':self.binding['operation_id'],'tick_phase':self.pair.phase,'round':len(self.pair.rounds)}
            request['allocation_inputs']={'selected_budget':self.selected,'restore_budget':self.restore_budget}
        # Validate/bound every parent encoding and copy before starting a child.
        # Private snapshot: all subsequent encoding/accounting below refers to
        # these same owned bytes, never a caller dictionary plus stale bytes.
        request=json_copy(request,_deadline=d);self.current=request['current']
        encoded=_work_bound(request, self._selected_budget(), d)
        data = encoded + b'\n'
        if len(data) > min(8 * 1024 * 1024, self.budgets['max_memory_bytes'] // 4, self.budgets['max_scratch_bytes'] // 2, self.budgets['max_source_bytes'], self.budgets['max_artifact_bytes'], self.selected['max_document_bytes']):
            raise SafeError('budget-exceeded')
        self.identity = _fixed_identity(d)
        parent = _verification_parent([*self.policy['forbidden_roots'],*self.protected_roots],d)
        _deadline_check(d)
        try:
            self.request_digest = bytes_digest(encoded, _deadline=d)
            self.request_file_hash=bytes_digest(data,_deadline=d);self.request_file_bytes=len(data);self.sealed={}
            self.seen = {'request.json'}
            if self.pair is not None:
                self.pair.attach(self,request,data,parent)
                self.seen.add('request.ready')
            else:
                self.tree = OwnedTree(parent, prefix='.trasporto-s06-current-',deadline=d);self.root=self.tree.root
                _deadline_check(d); self.tree.write('request.json', data); _deadline_check(d)
                function = '_materialization_environment_snapshot_worker' if self.environment_followup else '_materialization_snapshot_worker' if self.materialization else '_capture_snapshot_worker'
                program = ('import sys;sys.path.insert(0,sys.argv[1]);from trasporto.s06_validation import '+function+';'+function+'(sys.argv[2],float(sys.argv[3]))')
                self.argv = [str(Path(sys.executable).resolve()), '-I', '-B', '-c', program,str(Path(__file__).resolve().parent.parent), str(self.root/'request.json'),str(d)]
                def supervise():
                    try:run_bounded(self.argv,self.root/'stdout',environment=_worker_environment(self.root),cwd=self.root,budgets=self.budgets,scratch_root=self.root,owned_ledger=None,deadline=d)
                    except BaseException as exc:self.failure=exc
                self.thread=threading.Thread(target=supervise,name='trasporto-s06-current-watchdog');self.thread.start()
            self._wait('freeze.need', 'freeze', 'need')
            observed = self.context.freeze_observer(json_copy(self.binding, _deadline=d), self.phase)
            _deadline_check(d)
            self._respond('freeze', observed)
            self.result = self._wait('freeze.ok', 'freeze', 'ok')['value']
            if self.result!=observed:raise SafeError('backend-refused')
            self.next_stage = 1
            return self
        except BaseException:
            self.close(abort=True)
            raise

    def _selected_budget(self):
        # The original complete selected S06 record, not an invented allowance.
        return self.selected

    @classmethod
    def open(cls, context, binding, phase, policy, *, deadline, budgets,
             restore_budget=None, materialization=False, protected_roots=(), environment_followup=False, pair=None):
        value = cls(context, binding, phase, policy, deadline=deadline, budgets=budgets,
                    restore_budget=restore_budget, materialization=materialization,protected_roots=protected_roots,environment_followup=environment_followup,pair=pair)
        value.selected = budgets
        return value

    def _known_nodes(self, *, full=True, _prior=True, _checked=False, _directory=None):
        """Closed filenames, no link following or unknown protocol objects."""
        from .transport import OwnedTree,_metadata
        if self.pair is not None and not _checked:
            with self.pair.namespace_pass() as directories:
                total=0
                selected=self.pair.rounds[:self.pair.rounds.index(self)+1] if _prior else (self,)
                for proof in iter_deadline(selected,self.deadline):
                    total+=proof._known_nodes(full=full,_prior=False,_checked=True,_directory=directories[proof.root])
                return total
        if not _checked:
            if self.pair is None:self.tree.check(deadline=self.deadline)
            else:self.pair.top()
        total=0
        allowed = {'request.json', 'stdout', 'abort'} if self.pair is None else {'request.json','request.ready'}
        if self.pair is not None:
            if _prior:
                for previous in self.pair.rounds[:self.pair.rounds.index(self)]:total+=previous._known_nodes(full=full,_prior=False,_checked=True)
        if self.pair is None:
            for stage in self.sequence:
                allowed |= {stage + suffix + ready for suffix in (('.ok',) if stage=='complete' else ('.need', '.reply', '.ok')) for ready in ('',)}
        directory_context=_protocol_directory(self.root,self.tree.entries[self.root],self.deadline) if full and _directory is None else None
        directory=directory_context.__enter__() if directory_context is not None else _directory
        try:
            # One bounded, fresh directory vector per pass. Predecessor
            # existence is a property of this SAME vector; every member still
            # receives its full independent descriptor/content checks below.
            entries=[]
            with os.scandir(directory[0] if directory is not None else self.root) as scan:
                for entry in iter_deadline(scan,self.deadline):
                    entries.append(entry)
                    if len(entries)>self.budgets['max_entries']:raise SafeError('budget-exceeded')
            present={entry.name for entry in iter_deadline(entries,self.deadline)}
            if not self.seen<=present:raise SafeError('source-drift')
            for entry in iter_deadline(entries, self.deadline):
                p=self.root/entry.name;info=entry.stat(follow_symlinks=False);_deadline_check(self.deadline)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_mode&0o077 or info.st_uid!=os.getuid():raise SafeError('path-unsafe')
                if p.name not in allowed:
                    raise SafeError('backend-refused')
                if p.name=='request.ready' and info.st_size:raise SafeError('backend-refused')
                if p.name not in ('request.json','request.ready','stdout','abort'):
                    stage,kind,*tail=p.name.split('.')
                    index=self.sequence.index(stage)
                    if index and self.sequence[index-1]+'.ok' not in present:raise SafeError('backend-refused')
                    if stage!='complete' and kind in ('reply','ok') and stage+'.need' not in present:raise SafeError('backend-refused')
                    if stage!='complete' and kind=='ok' and stage+'.reply' not in present:raise SafeError('backend-refused')
                    if tail and info.st_size!=0:raise SafeError('backend-refused')
                identity=(info.st_dev,info.st_ino,info.st_uid,stat.S_IFMT(info.st_mode),info.st_nlink)
                if p.name=='request.json':
                    if full and _protocol_metadata(p,self.budgets['max_source_bytes'],self.deadline,_directory=directory)['sha256']!=self.request_file_hash:raise SafeError('source-drift')
                else:
                    total+=info.st_size
                    if total>self.budgets['max_command_bytes']:raise SafeError('budget-exceeded')
                if full and p.name in self.sealed:
                    actual=_protocol_metadata(p,self.budgets['max_command_bytes'],self.deadline,_directory=directory)
                    if p.name in self.sealed and self.sealed[p.name]!=actual:raise SafeError('source-drift')
                    self.sealed[p.name]=actual
                if p.name not in self.seen:
                    self.tree.register(p); self.seen.add(p.name)
                elif p in self.tree.entries and self.tree.entries[p] != identity:
                    raise SafeError('source-drift')
        finally:
            if directory_context is not None:directory_context.__exit__(None,None,None)
            if self.pair is not None and not _checked:self.pair.anchors()
        return total

    def _wait(self, filename, stage, kind):
        d = self.deadline
        if self.pair is not None and self.pair.channel is not None:
            if filename!=stage+'.'+kind:raise SafeError('backend-refused')
            return self.pair.channel.receive(self,stage,kind)
        path = self.root / filename
        while True:
            _deadline_check(d)
            if path.exists():
                # Full closed vector/hash verification precedes ANY accepted
                # message or trusted observation. Polling is not acceptance.
                self._known_nodes()
                try:
                    with _protocol_directory(self.root,self.tree.entries[self.root],d) as directory:
                        message,metadata=_frame_json(path,self.budgets['max_command_bytes'],d,_directory=directory,_allow_partial=filename not in self.sealed,_expected_identity=self.tree.entries[path])
                        fields(message, ('schema', 'request_digest', 'phase', 'stage', 'kind', 'value'))
                        if (message['schema'], message['request_digest'], message['phase'], message['stage'], message['kind']) != ('trasporto-s06-current-message-v1', self.request_digest, self.phase, stage, kind):raise SafeError('backend-refused')
                        if kind=='need' and message['value'] is not None:raise SafeError('backend-refused')
                        if self.pair is not None:self.pair.account(str(path),message,self.selected,self.budgets)
                        if filename in self.sealed and self.sealed[filename]!=metadata:raise SafeError('source-drift')
                        self.sealed[filename]=metadata
                    _deadline_check(d);return message
                except _IncompleteFrame:
                    pass
            self._known_nodes(full=False)
            if self.thread is not None and not self.thread.is_alive():
                self._known_nodes()
                failure=self.failure if self.pair is None else self.pair.failure
                if isinstance(failure, SafeError): raise failure
                output=_protocol_json((self.root if self.pair is None else self.tree.root)/'stdout',max_bytes=4096,_deadline=d)
                if type(output) is dict and set(output)=={'ok','error','request_digest'} and output['ok'] is False and output['request_digest']==self.request_digest and type(output['error']) is str and 0<len(output['error'])<=512:raise SafeError(output['error'])
                raise SafeError('backend-refused')
            time.sleep(min(.005, max(0, d - time.monotonic())))

    def _respond(self, stage, value):
        from .relocation import _work_bound
        d = self.deadline
        message = {'schema': 'trasporto-s06-current-message-v1', 'request_digest': self.request_digest,
                   'phase': self.phase, 'stage': stage, 'kind': 'reply', 'value': value}
        message=json_copy(message,_deadline=d)
        encoded=_work_bound(message, self.selected, d)
        if len(encoded) > min(self.budgets['max_command_bytes'], self.budgets['max_memory_bytes'] // 4):
            raise SafeError('budget-exceeded')
        path = self.root / (stage + '.reply')
        if self.pair is not None:self.pair.account(str(path),message,self.selected,self.budgets,_encoded=encoded)
        data=encoded+b'\n'
        if self.pair is not None and self.pair.channel is not None:
            self.pair.channel.send(self,message,data);_deadline_check(d);return
        self.tree.write(path.relative_to(self.tree.root).as_posix(),data);self.seen.add(path.name)
        self.sealed[path.name]={'bytes':len(data),'sha256':bytes_digest(data,_deadline=d)}
        _deadline_check(d)

    def await_guard(self):
        self._await_next('guard')

    def await_identity(self):
        self._await_next('identity')

    def await_writers(self):
        self._await_next('writers')

    def _await_next(self,stage):
        _deadline_check(self.deadline)
        if self.next_stage>=len(self.sequence) or self.sequence[self.next_stage]!=stage:raise SafeError('backend-refused')
        self._wait(stage+'.need',stage,'need');self.awaited_stage=stage

    def guard(self, value):
        self._step('guard', value)

    def identity_observation(self, value):
        self._step('identity', value)

    def writers(self, value):
        self._step('writers', value)

    def _step(self, stage, value):
        _deadline_check(self.deadline)
        if self.next_stage >= len(self.sequence) or self.sequence[self.next_stage] != stage:
            raise SafeError('backend-refused')
        if self.awaited_stage==stage:
            # The need was fully accepted before this trusted reader. Its
            # actual sealed bytes, all peers and root/ledger are freshly
            # checked AFTER the reader; only duplicate decoding is omitted.
            self._known_nodes();self.awaited_stage=None
        else:self._wait(stage + '.need', stage, 'need')
        self._respond(stage, value)
        answer = self._wait(stage + '.ok', stage, 'ok')
        if answer['value'] != digest(value, _deadline=self.deadline):
            raise SafeError('backend-refused')
        self.next_stage += 1

    def environment_current(self, context, binding, policy, deadline, budgets):
        # Only the constructor-selected subsequent environment check can use
        # this finite lifetime. No cached currentness or earlier observation.
        if not self.environment_followup or context is not self.context or binding!=self.binding or policy!=self.policy or deadline!=self.deadline or budgets!=self.selected:
            raise SafeError('capability-unaccepted')
        from . import capture
        d=self.deadline
        self._await_next('environment-current')
        now=context.clock();_deadline_check(d)
        capture._shape(capture._DEFS['Policy']['properties']['now'],now);_deadline_check(d)
        capture._fresh({'start':policy['now'],'end':policy['now']},policy['expires_at'],dict(policy,now=now));_deadline_check(d)
        current=context.current_reader();_deadline_check(d)
        self._step('environment-current',{'now':now,'current':current})
        # The child authenticates the COMPLETE fresh registry before asking
        # for the next trusted freeze observation, exactly as the original.
        self._await_next('environment-freeze')
        observed=context.freeze_observer(json_copy(binding,_deadline=d),'environment-probe');_deadline_check(d)
        self._step('environment-freeze',observed)

    def close(self, *, abort=False):
        if self.pair is not None:return
        if self.thread is not None:
            if abort and self.thread.is_alive() and time.monotonic() < self.deadline:
                try:
                    self.tree.write('abort', b'')
                except BaseException:
                    pass
            # The existing watchdog owns the child/reaper. Never abandon its
            # foreground thread, adopt a stale PID, or signal an unknown group.
            self.thread.join()
        if self.tree is not None:
            self._known_nodes() if time.monotonic() < self.deadline else None
            self.tree.cleanup(deadline=self.deadline)

    def __exit__(self, kind, value, traceback):
        try:
            if kind is None:
                if self.pair is not None:
                    if self.next_stage!=len(self.sequence)-1:raise SafeError('backend-refused')
                    message=self._wait('complete.ok','complete','ok')
                    if message['value']!=self.request_digest:raise SafeError('backend-refused')
                    self.next_stage+=1
                    if _fixed_identity(self.deadline)!=self.identity:raise SafeError('source-drift')
                    return
                if self.next_stage != len(self.sequence): raise SafeError('backend-refused')
                self.thread.join()
                _deadline_check(self.deadline)
                if self.failure is not None: raise self.failure
                output = _protocol_json(self.root / 'stdout', max_bytes=4096, _deadline=self.deadline)
                if output != {'ok': True, 'request_digest': self.request_digest}:
                    raise SafeError('backend-refused')
                if _fixed_identity(self.deadline) != self.identity: raise SafeError('source-drift')
        finally:
            self.close(abort=True)


def _snapshot_worker(request_path, materialization, environment_followup=False, paired=False, _expected_digest=None, _absolute_deadline=None, _channel=None, _request=None):
    """Only two fixed internal entrypoints below can reach this protocol."""
    from .capture import CaptureExecutionContext
    from . import operator, evidence
    root = Path(request_path).parent
    _deadline_check(_absolute_deadline)
    request = _protocol_json(request_path,_deadline=_absolute_deadline) if _request is None else _request
    fields(request, ('binding', 'checkpoint', 'head', 'current', 'now', 'phase', 'policy', 'deadline'),(('pair','allocation_inputs') if _channel is not None else ('pair',)) if paired else ())
    d = request['deadline']
    if _absolute_deadline is None or d!=_absolute_deadline:raise SafeError('binding-mismatch')
    _deadline_check(d)
    selected = digest(request, _deadline=d)
    if _expected_digest is not None and selected!=_expected_digest:raise SafeError('source-drift')
    if _channel is not None:_channel.bind(request)
    def emit(stage, kind, value):
        message={'schema':'trasporto-s06-current-message-v1','request_digest':selected,'phase':request['phase'],'stage':stage,'kind':kind,'value':value}
        if _channel is not None:_channel.send(message)
        else:exclusive_json(root/(stage+'.'+kind),message,_deadline=d)
        _deadline_check(d)
    def gate(stage):
        emit(stage,'need',None)
        if _channel is not None:return _channel.receive(stage)
        reply_identity=None
        while True:
            _deadline_check(d)
            if (root/'abort').exists() or (paired and (root.parent/'abort').exists()):raise SafeError('backend-refused')
            p=root/(stage+'.reply')
            if p.exists():
                if reply_identity is None:
                    info=p.lstat();_deadline_check(d);reply_identity=(info.st_dev,info.st_ino,info.st_uid,stat.S_IFMT(info.st_mode),info.st_nlink)
                try:value,_metadata=_frame_json(p,8*1024*1024,d,_allow_partial=True,_expected_identity=reply_identity)
                except _IncompleteFrame:
                    time.sleep(min(.005,max(0,d-time.monotonic())));continue
                fields(value,('schema','request_digest','phase','stage','kind','value'))
                if (value['schema'],value['request_digest'],value['phase'],value['stage'],value['kind'])!=('trasporto-s06-current-message-v1',selected,request['phase'],stage,'reply'):raise SafeError('backend-refused')
                return value['value']
            time.sleep(min(.005,max(0,d-time.monotonic())))
    try:
        ctx = CaptureExecutionContext(expected_binding=request['binding'], trusted_checkpoint=request['checkpoint'], expected_head=request['head'], current_reader=lambda: request['current'], freeze_observer=lambda binding, phase: gate('freeze'), clock=lambda: request['now'], receipt_root=root, namespace_guard=lambda *a: None)
        result = ctx.check_current(request['binding'], request['phase'], request['policy'])
        _deadline_check(d); emit('freeze', 'ok', result)
        if materialization:
            guard = gate('guard'); operator._inputs(guard); _deadline_check(d); emit('guard', 'ok', digest(guard, _deadline=d))
            identity = gate('identity'); operator._inputs(dict(guard, identity=identity)); _deadline_check(d); emit('identity', 'ok', digest(identity, _deadline=d))
            writers = gate('writers'); fields(writers, ('records', 'requirements', 'binding', 'now'))
            evidence.check_requirements(writers['requirements']); evidence.verify_evidence_set(writers['records'], writers['requirements'], binding=writers['binding'], now=evidence.timestamp(writers['now']))
            _deadline_check(d); emit('writers', 'ok', digest(writers, _deadline=d))
        if environment_followup:
            current=gate('environment-current');fields(current,('now','current'))
            def environment_freeze(binding,phase):
                _deadline_check(d);emit('environment-current','ok',digest(current,_deadline=d))
                return gate('environment-freeze')
            fresh=CaptureExecutionContext(expected_binding=request['binding'],trusted_checkpoint=request['checkpoint'],expected_head=request['head'],current_reader=lambda:current['current'],freeze_observer=environment_freeze,clock=lambda:current['now'],receipt_root=root,namespace_guard=lambda *a:None)
            observed=fresh.check_current(request['binding'],'environment-probe',request['policy'])
            _deadline_check(d);emit('environment-freeze','ok',digest(observed,_deadline=d))
        if paired:
            emit('complete','ok',selected);return selected
        print(canonical({'ok': True, 'request_digest': selected}, _deadline=d).decode())
    except SafeError as exc:
        if paired:raise
        if time.monotonic()<d:print(canonical({'ok':False,'error':str(exc),'request_digest':selected},_deadline=d).decode())
        else:raise SystemExit(1)


def _paired_materialization_snapshot_worker(request_path,deadline,*,_framed=False):
    # Exactly two fixed fresh rounds; stdin/stderr are constructor-only pipes.
    _deadline_check(deadline)
    if not _framed:raise SafeError('capability-unaccepted')
    channel=_ChildTickChannel(deadline);first_path=Path(request_path);first=channel.request(first_path);d=first['deadline']
    if d!=deadline:raise SafeError('binding-mismatch')
    fields(first['pair'],('nonce','operation_id','tick_phase','round'))
    if first['pair']['round']!=0 or first['pair']['operation_id']!=first['binding']['operation_id']:raise SafeError('backend-refused')
    selected=[]
    for index in range(2):
        root=first_path.parent.parent/('round-'+str(index))
        while not (root/'request.ready').exists():
            _deadline_check(d)
            if (root.parent/'abort').exists():raise SafeError('backend-refused')
            time.sleep(min(.005,max(0,d-time.monotonic())))
        request=first if index==0 else channel.request(root/'request.json')
        expected=dict(first['pair'],round=index)
        if request.get('pair')!=expected or any(request[k]!=first[k] for k in ('binding','checkpoint','head','policy','deadline','phase','allocation_inputs')):raise SafeError('backend-refused')
        selected.append(_snapshot_worker(root/'request.json',True,True,True,_expected_digest=digest(request,_deadline=d),_absolute_deadline=deadline,_channel=channel,_request=request))
    channel.finish()
    print(canonical({'ok':True,'request_digests':selected},_deadline=d).decode())


def _capture_snapshot_worker(request_path,deadline):
    _snapshot_worker(request_path, False,_absolute_deadline=deadline)


def _materialization_snapshot_worker(request_path,deadline):
    _snapshot_worker(request_path, True,_absolute_deadline=deadline)

def _materialization_environment_snapshot_worker(request_path,deadline):
    _snapshot_worker(request_path, True, True,_absolute_deadline=deadline)


def _check_current(context, binding, phase, policy, *, deadline, budgets,
                   restore_budget=None):
    with _CurrentSnapshot.open(context, binding, phase, policy, deadline=deadline,
                               budgets=budgets, restore_budget=restore_budget) as proof:
        return json_copy(proof.result, _deadline=deadline)
