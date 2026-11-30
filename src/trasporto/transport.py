"""Explicit native-age file preparation; no networking or sender authentication.

Callers protect ancestor directories against hostile concurrent modification.
External executables are operator-trusted code, never selected by a receipt.
"""
import hashlib
import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from .archive import _publish
from .integrity import _deadline_check,iter_deadline,SafeError, digest, fields, identifier, overlaps, safe_path

DEFAULT_BYTES=1024*1024*1024
BECH32='023456789acdefghjklmnpqrstuvwxyz'

def _sha(value):
    if not isinstance(value,str) or not re.fullmatch('[0-9a-f]{64}',value):
        raise SafeError('explicit SHA-256 digest required')
    return value

def _bounds(max_input_bytes,max_output_bytes,timeout):
    if any(type(x) is not int or x<1 for x in (max_input_bytes,max_output_bytes)):
        raise SafeError('positive byte bounds required')
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<timeout<=3600:
        raise SafeError('bounded positive timeout required')

def _regular(path,*,private=False,deadline=None):
    path=safe_path(path,_deadline=deadline)
    try:
        info=path.lstat();_deadline_check(deadline)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
            raise SafeError('single-link regular file required')
        if private and (info.st_mode&0o077 or info.st_uid!=os.getuid()):
            raise SafeError('private identity ownership and permissions required')
        return path,info
    except OSError:raise SafeError('cannot inspect required file') from None

def _executable(value):
    path,info=_regular(value)
    if not info.st_mode&0o111:raise SafeError('explicit executable required')
    return path

def _retention_capability():
    if not callable(getattr(os,'waitid',None)) or not all(hasattr(os,k) for k in ('WNOWAIT','WEXITED','WNOHANG','P_PID','CLD_EXITED','CLD_KILLED','CLD_DUMPED','getpgid','getsid')):
        raise SafeError('capability-unaccepted')

class _RetainedChild:
    """Single-reaper ownership for a just-spawned start_new_session child.

    WNOWAIT observes exit without releasing the kernel's child/PID reservation.
    The executors must never poll/wait/reap until group cleanup has completed.
    This retention is the process-start-identity equivalent: a reused numeric
    PID cannot pass the still-waitable direct-child check. Concurrent external
    reapers are outside this single-owner contract and refuse if detected.
    """
    def __init__(self,process):
        _retention_capability()
        self.process=process;self.pid=process.pid;self.pgid=process.pid
        self.status()
    def status(self):
        if self.process.pid!=self.pid or self.process.returncode is not None:raise SafeError('backend-cleanup-unknown')
        try:value=os.waitid(os.P_PID,self.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
        except (OSError,ChildProcessError):raise SafeError('backend-cleanup-unknown') from None
        if value is None:
            try:
                if os.getpgid(self.pid)!=self.pgid or os.getsid(self.pid)!=self.pid:raise SafeError('backend-cleanup-unknown')
            except ProcessLookupError:
                # Darwin can remove the live process record just before its
                # exit status becomes waitable. WNOWAIT still proves that this
                # is our unreaped direct child; its PID cannot be reused.
                try:value=os.waitid(os.P_PID,self.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                except (OSError,ChildProcessError):raise SafeError('backend-cleanup-unknown') from None
            except OSError:raise SafeError('backend-cleanup-unknown') from None
        if value is None:return None
        if value.si_pid!=self.pid or value.si_code not in (os.CLD_EXITED,os.CLD_KILLED,os.CLD_DUMPED):raise SafeError('backend-cleanup-unknown')
        return value.si_status if value.si_code==os.CLD_EXITED else -value.si_status

def _group_has_live_members(pgid,*,_ownership=None):
    """Bounded fixed POSIX read-only proof, including Darwin's zombie EPERM.

    Darwin may report EPERM for an exited zombie-only group. Do not call that
    successful destructive cleanup, and do not signal an already absent group.
    The retained leader prevents group-ID reuse during inspection/signalling.
    """
    try:
        argv=['/bin/ps','-axo','pid=,pgid=,stat=']
        if _ownership is not None:
            if type(_ownership) is not _RetainedChild or _ownership.pgid!=pgid:raise SafeError('backend-cleanup-unknown')
            _ownership.status() # still kernel-retained; no PID/group reuse
            argv=['/bin/ps','-g',str(pgid),'-o','pid=,pgid=,stat=']
        result=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=1,env={'PATH':os.defpath})
        if result.returncode or len(result.stdout)>8*1024*1024 or _ownership is not None and not result.stdout.strip():raise SafeError('backend-cleanup-unknown')
        live=False
        for line in result.stdout.splitlines():
            parts=line.split()
            if len(parts)!=3:raise SafeError('backend-cleanup-unknown')
            if int(parts[1])==pgid and not parts[2].startswith(b'Z'):live=True
        return live
    except (OSError,ValueError,subprocess.SubprocessError):raise SafeError('backend-cleanup-unknown') from None

def _stop_owned_process(process,*,ownership=None):
    """Signal only while exact direct-child ownership is kernel-retained.

    Unbound/reaped/reused identities never authorize a destructive signal.
    Group denial remains unknown; a still-owned direct child can be killed and
    reaped within one second, with stdout closed even when descendants survive.
    """
    unknown=False;admitted=False
    try:
        try:
            if ownership is None:
                # Read-only absence can close a previously reaped child; an
                # existing group with a reusable ID cannot be claimed as ours.
                if process.returncode is None or _group_has_live_members(process.pid):raise SafeError('backend-cleanup-unknown')
            else:
                if type(ownership) is not _RetainedChild or ownership.process is not process:raise SafeError('backend-cleanup-unknown')
                code=ownership.status();admitted=True
                if code is None or _group_has_live_members(ownership.pgid,_ownership=ownership):
                    ownership.status() # fresh kernel waitability before signal
                    try:os.killpg(ownership.pgid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    except OSError:
                        unknown=True
                        # No Popen.kill/poll: those may reap before signalling.
                        if ownership.status() is None:os.kill(ownership.pid,signal.SIGKILL)
        except (OSError,SafeError):unknown=True
        if admitted or process.returncode is not None:
            try:process.wait(timeout=1)
            except (OSError,subprocess.TimeoutExpired):unknown=True
    finally:
        if process.stdout is not None:process.stdout.close()
    if unknown:raise SafeError('backend-cleanup-unknown')

def _run(argv,output,*,timeout,max_bytes,stdin=None,env=None,cwd=None,owned_ledger=None,resource_budget=None):
    """Stream bounded stdout to an owned file; discard potentially secret stderr.

    A process group is killed on refusal, including descendants retaining pipes.
    No shell, ambient credentials or unbounded communicate/capture_output.
    """
    _retention_capability()
    process=None;ownership=None;selector=selectors.DefaultSelector();deadline=time.monotonic()+timeout
    if resource_budget is not None:
        from .capture import validate
        validate('Budget',resource_budget)
        if owned_ledger is None:raise SafeError('capability-unaccepted')
    def limits():
        import resource
        resource.setrlimit(resource.RLIMIT_FSIZE,(resource_budget['max_artifact_bytes'],resource_budget['max_artifact_bytes']))
        cpu=max(1,int(math.ceil(timeout))+1);resource.setrlimit(resource.RLIMIT_CPU,(cpu,cpu))
    try:
        with open(output,'xb') as target:
            os.chmod(output,0o600)
            if owned_ledger is not None:owned_ledger.register(Path(output))
            process=subprocess.Popen([str(x) for x in argv],stdin=stdin if stdin is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env if env is not None else {'PATH':os.defpath},
                cwd=cwd,start_new_session=True,preexec_fn=limits if resource_budget is not None else None)
            ownership=_RetainedChild(process)
            selector.register(process.stdout,selectors.EVENT_READ);total=0
            while selector.get_map() or ownership.status() is None:
                if resource_budget is not None:
                    from .capture_backends import inspect_process_budget
                    inspect_process_budget(process.pid,resource_budget,owned_ledger.root)
                remaining=deadline-time.monotonic()
                if remaining<=0:raise SafeError('external command timed out')
                for key,_ in selector.select(min(remaining,0.1)):
                    chunk=os.read(key.fileobj.fileno(),min(65536,max_bytes-total+1))
                    if not chunk:selector.unregister(key.fileobj);continue
                    total+=len(chunk)
                    if total>max_bytes:raise SafeError('external output byte bound exceeded')
                    target.write(chunk)
            remaining=deadline-time.monotonic()
            if remaining<=0:raise SafeError('external command timed out')
            code=ownership.status()
            if code is None:raise SafeError('external command timed out')
            if code:raise SafeError('external command failed')
            target.flush();os.fsync(target.fileno())
    except OSError:raise SafeError('external command could not run safely') from None
    finally:
        selector.close()
        if process is not None:
            _stop_owned_process(process,ownership=ownership)

def _version(executable,stage,timeout,*,env=None,cwd=None,owned_ledger=None,resource_budget=None):
    output=stage/'version'
    _run([executable,'--version'],output,timeout=timeout,max_bytes=256,env=env,cwd=cwd,owned_ledger=owned_ledger,resource_budget=resource_budget)
    try:value=output.read_bytes().strip()
    finally:
        output.unlink()
        if owned_ledger is not None:owned_ledger.entries.pop(output)
    if value not in (b'v1.3.2',b'1.3.2'):raise SafeError('unsupported age version')

def _metadata(path,limit,*,deadline=None):
    if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
    path,info=_regular(path,deadline=deadline)
    if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
    if info.st_size>limit:raise SafeError('input byte bound exceeded')
    h=hashlib.sha256();total=0
    try:
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
            before=os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or _snapshot(info)!=_snapshot(before):raise SafeError('input changed during file operation')
            while True:
                if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
                chunk=stream.read(65536)
                if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
                if not chunk:break
                total+=len(chunk)
                if total>limit:raise SafeError('input byte bound exceeded')
                h.update(chunk)
                if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
            after=os.fstat(stream.fileno())
        if _snapshot(info)!=_snapshot(before) or _snapshot(before)!=_snapshot(after) or total!=info.st_size:
            raise SafeError('input changed during file operation')
    except OSError:raise SafeError('cannot safely read input') from None
    result={'bytes':total,'sha256':h.hexdigest()};_deadline_check(deadline);return result

def _snapshot(info):return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)

def _bindings(operation,generation,plan_digest):
    identifier(operation);identifier(generation);_sha(plan_digest)

def _receipt(value):
    fields(value,('schema','algorithm','operation','generation','plan_digest','plaintext','ciphertext'))
    if type(value['schema']) is not int or value['schema']!=1 or value['algorithm']!='age-1.3.2-X25519':raise SafeError('unsupported receipt')
    _bindings(value['operation'],value['generation'],value['plan_digest'])
    for name in ('plaintext','ciphertext'):
        fields(value[name],('bytes','sha256'))
        if type(value[name]['bytes']) is not int or value[name]['bytes']<0:raise SafeError('invalid receipt byte count')
        _sha(value[name]['sha256'])
    return value

def _prepare(source,destination,executable,identity,max_input_bytes,max_output_bytes,timeout,*,deadline=None):
    _bounds(max_input_bytes,max_output_bytes,timeout)
    source,_=_regular(source);destination=safe_path(destination);executable=_executable(executable)
    paths=[source,executable]+([identity] if identity else [])
    if destination.exists() or any(overlaps(destination,p) for p in paths):raise SafeError('fresh disjoint output required')
    if identity and overlaps(source,identity):raise SafeError('identity and source overlap refused')
    _metadata(source,max_input_bytes,deadline=deadline)
    try:
        if shutil.disk_usage(destination.parent).free<max_output_bytes+65536:raise SafeError('insufficient free space for output bound')
    except OSError:raise SafeError('cannot establish output free space') from None
    return source,destination,executable

def seal_file(source,destination,*,executable,recipient,operation,generation,plan_digest,
              max_input_bytes=DEFAULT_BYTES,max_output_bytes=DEFAULT_BYTES,timeout=120,environment=None,resource_budget=None):
    """Seal to a fresh file, returning path-free canonical receipt content."""
    _bindings(operation,generation,plan_digest);_bounds(max_input_bytes,max_output_bytes,timeout);deadline=time.monotonic()+timeout;command_deadline=deadline-min(.05,timeout/10)
    if not isinstance(recipient,str) or not re.fullmatch('age1['+BECH32+']{58}',recipient):raise SafeError('native X25519 recipient required')
    source,destination,executable=_prepare(source,destination,executable,None,max_input_bytes,max_output_bytes,timeout,deadline=deadline)
    stage=None
    try:
        ledger=OwnedTree(destination.parent,prefix='.trasporto-transport-');stage=ledger.root
        _version(executable,stage,max(.001,command_deadline-time.monotonic()),env=environment,owned_ledger=ledger,resource_budget=resource_budget)
        recipient_file=ledger.write('recipient',(recipient+'\n').encode('ascii'))
        before=_metadata(source,max_input_bytes,deadline=deadline);output=stage/'payload'
        with os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
            _run([executable,'-R',recipient_file],output,stdin=stream,timeout=max(.001,command_deadline-time.monotonic()),max_bytes=max_output_bytes,env=environment,owned_ledger=ledger,resource_budget=resource_budget)
        if _metadata(source,max_input_bytes,deadline=deadline)!=before:raise SafeError('input changed during seal')
        receipt={'schema':1,'algorithm':'age-1.3.2-X25519','operation':operation,'generation':generation,'plan_digest':plan_digest,
                 'plaintext':before,'ciphertext':_metadata(output,max_output_bytes,deadline=deadline)}
        if not receipt['ciphertext']['bytes']:raise SafeError('empty ciphertext refused')
        safe_path(destination);ledger.check();_publish(output,destination);ledger.entries.pop(output)
        return receipt
    except OSError:raise SafeError('file seal refused') from None
    finally:
        if stage is not None:ledger.cleanup(deadline=deadline)

def unseal_file(source,destination,*,executable,identity,receipt,trusted_receipt_digest,
                expected_operation,expected_generation,expected_plan_digest,
                max_input_bytes=DEFAULT_BYTES,max_output_bytes=DEFAULT_BYTES,timeout=120,environment=None,resource_budget=None):
    """Publish only after age authentication and independent receipt bindings."""
    _sha(trusted_receipt_digest);_bindings(expected_operation,expected_generation,expected_plan_digest);_bounds(max_input_bytes,max_output_bytes,timeout);deadline=time.monotonic()+timeout;command_deadline=deadline-min(.05,timeout/10)
    _receipt(receipt)
    if digest(receipt)!=trusted_receipt_digest:raise SafeError('trusted receipt digest mismatch')
    if (receipt['operation'],receipt['generation'],receipt['plan_digest'])!=(expected_operation,expected_generation,expected_plan_digest):
        raise SafeError('independent receipt binding mismatch')
    identity,info=_regular(identity,private=True)
    if info.st_size>4096:raise SafeError('native single identity required')
    try:
        lines=[line.strip() for line in identity.read_text('ascii').splitlines() if line.strip() and not line.startswith('#')]
    except (OSError,UnicodeError):raise SafeError('cannot read native identity') from None
    if len(lines)!=1 or not re.fullmatch('AGE-SECRET-KEY-1['+BECH32.upper()+']{58}',lines[0]):raise SafeError('native single identity required')
    source,destination,executable=_prepare(source,destination,executable,identity,max_input_bytes,max_output_bytes,timeout,deadline=deadline)
    if receipt['plaintext']['bytes']>max_output_bytes:raise SafeError('receipt output byte bound exceeded')
    if _metadata(source,max_input_bytes,deadline=deadline)!=receipt['ciphertext']:raise SafeError('ciphertext receipt mismatch')
    stage=None
    try:
        ledger=OwnedTree(destination.parent,prefix='.trasporto-transport-');stage=ledger.root
        _version(executable,stage,max(.001,command_deadline-time.monotonic()),env=environment,owned_ledger=ledger,resource_budget=resource_budget);output=stage/'payload'
        # Copy only the already validated native identity into private owned stage.
        key=ledger.write('identity',(lines[0]+'\n').encode('ascii'))
        with os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
            _run([executable,'-d','-i',key],output,stdin=stream,timeout=max(.001,command_deadline-time.monotonic()),max_bytes=max_output_bytes,env=environment,owned_ledger=ledger,resource_budget=resource_budget)
        if _metadata(source,max_input_bytes,deadline=deadline)!=receipt['ciphertext']:raise SafeError('ciphertext changed during unseal')
        if _metadata(output,max_output_bytes,deadline=deadline)!=receipt['plaintext']:raise SafeError('recovered plaintext receipt mismatch')
        safe_path(destination);ledger.check();_publish(output,destination);ledger.entries.pop(output)
        return destination
    except OSError:raise SafeError('file unseal refused') from None
    finally:
        if stage is not None:ledger.cleanup(deadline=deadline)

class OwnedTree:
    """A small identity ledger for protected task-owned physical scratch.

    Callers register each output they create. Adoption of fixed-provider output
    is explicit and allowed only under the protected-namespace contract.
    Unknown/replaced entries are retained, never recursively deleted.
    """
    def __init__(self,parent,*,prefix='.trasporto-owned-',deadline=None):
        self.deadline=deadline;_deadline_check(deadline)
        parent=safe_path(parent,_deadline=deadline);self.parent=parent;self.parent_identity=self.identity(parent);_deadline_check(deadline)
        self.root=Path(tempfile.mkdtemp(prefix=prefix,dir=parent));_deadline_check(deadline);self.root.chmod(0o700);self.entries={self.root:self.identity(self.root)};_deadline_check(deadline)
    def _tick(self,deadline=None):
        deadline=self.deadline if deadline is None else deadline if self.deadline is None else min(deadline,self.deadline)
        _deadline_check(deadline);return deadline
    @staticmethod
    def identity(path):
        s=path.lstat();return s.st_dev,s.st_ino,s.st_uid,stat.S_IFMT(s.st_mode),s.st_nlink if not stat.S_ISDIR(s.st_mode) else None
    def check(self,*,deadline=None):
        deadline=self.deadline if deadline is None else deadline if self.deadline is None else min(deadline,self.deadline)
        if deadline is not None and time.monotonic()>=deadline:raise SafeError('cleanup-unknown')
        parent=self.identity(self.parent)
        if deadline is not None and time.monotonic()>=deadline:raise SafeError('cleanup-unknown')
        if parent!=self.parent_identity or self.identity(self.root)!=self.entries[self.root]:raise SafeError('cleanup-unknown')
        for p,v in self.entries.items():
            if deadline is not None and time.monotonic()>=deadline:raise SafeError('cleanup-unknown')
            actual=self.identity(p)
            if deadline is not None and time.monotonic()>=deadline:raise SafeError('cleanup-unknown')
            if actual!=v:raise SafeError('cleanup-unknown')
    def register(self,path,*,deadline=None):
        deadline=self._tick(deadline);path=Path(path);safe_path(path.parent,_deadline=deadline)
        if path!=self.root and self.root not in path.parents:raise SafeError('path-unsafe')
        s=path.lstat();self._tick(deadline)
        if not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode) or stat.S_ISLNK(s.st_mode)) or not stat.S_ISDIR(s.st_mode) and s.st_nlink!=1 or s.st_uid!=os.getuid():raise SafeError('path-unsafe')
        identity=self.identity(path);self._tick(deadline)
        if path in self.entries and self.entries[path]!=identity:raise SafeError('cleanup-unknown')
        self.entries[path]=identity;return path
    def adopt(self):
        self.check()
        for directory,dirs,files in os.walk(self.root,followlinks=False):
            for name in dirs+files:self.register(Path(directory)/name)
    def mkdir(self,relative,*,deadline=None):
        deadline=self._tick(deadline)
        from .integrity import relative as checked
        checked(relative);path=self.root/relative
        for p in iter_deadline(reversed([path,*[p for p in path.parents if p!=self.root and self.root in p.parents]]),deadline):
            exists=p.exists();self._tick(deadline)
            if not exists:p.mkdir(mode=0o700);self._tick(deadline);self.register(p,deadline=deadline)
        return path
    def write(self,relative,data):
        self._tick()
        from .integrity import relative as checked
        checked(relative);path=self.root/relative
        if path.parent!=self.root:self.mkdir(path.parent.relative_to(self.root).as_posix())
        self._tick();fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:self.register(path)
        except BaseException:os.close(fd);raise
        with os.fdopen(fd,'wb') as stream:
            self._tick();stream.write(data);self._tick();stream.flush();self._tick();os.fsync(stream.fileno());self._tick()
        self.check();return path
    def copy_file(self,relative,source,*,limit,deadline):
        """Bounded copy of one stable regular input into an exclusive owned file."""
        deadline=self._tick(deadline)
        from .integrity import relative as checked
        checked(relative);source,_=_regular(source,deadline=deadline);before=_metadata(source,limit,deadline=deadline);path=self.root/relative
        if path.parent!=self.root:self.mkdir(path.parent.relative_to(self.root).as_posix(),deadline=deadline)
        self._tick(deadline);fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:self.register(path,deadline=deadline)
        except BaseException:os.close(fd);raise
        with os.fdopen(fd,'wb') as out,os.fdopen(os.open(source,os.O_RDONLY|os.O_NOFOLLOW),'rb') as inp:
            total=0
            for block in iter_deadline(iter(lambda:inp.read(65536),b''),deadline):
                if time.monotonic()>=deadline:raise SafeError('budget-exceeded')
                total+=len(block)
                if total>limit:raise SafeError('budget-exceeded')
                out.write(block);self._tick(deadline)
            self._tick(deadline);out.flush();self._tick(deadline);os.fsync(out.fileno());self._tick(deadline)
        if _metadata(source,limit,deadline=deadline)!=before or _metadata(path,limit,deadline=deadline)!=before:raise SafeError('source-drift')
        self.check(deadline=deadline);return path
    def _observed(self,deadline):
        observed={self.root}
        def walk(root):
            _deadline_check(deadline)
            with os.scandir(root) as scan:
                for entry in iter_deadline(scan,deadline):
                    p=Path(entry.path)
                    if p not in self.entries:raise SafeError('cleanup-unknown')
                    observed.add(p)
                    if entry.is_dir(follow_symlinks=False):walk(p)
        walk(self.root);return observed
    def assert_exact(self):
        if self.deadline is not None:
            self.check();observed=self._observed(self.deadline)
            if observed!=set(self.entries):raise SafeError('cleanup-unknown')
            self._tick();return True
        self.check();observed={self.root}
        for directory,dirs,files in os.walk(self.root,followlinks=False):
            for name in dirs+files:observed.add(Path(directory)/name)
        if observed!=set(self.entries):raise SafeError('cleanup-unknown')
        return True
    def cleanup(self,*,deadline=None):
        deadline=self.deadline if deadline is None else deadline if self.deadline is None else min(deadline,self.deadline)
        self.check(deadline=deadline);observed={self.root}
        if self.deadline is not None:observed=self._observed(deadline)
        else:
            for directory,dirs,files in os.walk(self.root,followlinks=False):
                for name in dirs+files:observed.add(Path(directory)/name)
        if observed!=set(self.entries):raise SafeError('cleanup-unknown')
        self.check(deadline=deadline)
        for p in sorted(self.entries,key=lambda p:len(p.parts),reverse=True):
            if deadline is not None and time.monotonic()>=deadline:raise SafeError('cleanup-unknown')
            if self.identity(p)!=self.entries[p]:raise SafeError('cleanup-unknown')
            mode=p.lstat().st_mode
            if deadline is not None and time.monotonic()>=deadline:raise SafeError('cleanup-unknown')
            if stat.S_ISDIR(mode):p.rmdir()
            else:p.unlink()
