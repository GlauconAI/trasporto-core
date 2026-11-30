"""Bounded SYNTHETIC fixture transport, NOT an OpenClaw backup implementation.

Only the demo calls this module from the CLI. Real archive operations belong to
operator-reviewed official command plans. No production SQLite is opened here.
"""
import ctypes
import errno
import hashlib
import io
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import unicodedata
from pathlib import Path
from .integrity import SafeError,safe_path,relative,overlaps

MARKER=b'TRASPORTO SYNTHETIC FIXTURE ONLY v1\n'
MARKER_NAME='TRASPORTO_SYNTHETIC'
DEFAULT_MEMBERS=10000
DEFAULT_BYTES=64*1024*1024

def _limits(max_members,max_bytes,max_member_bytes):
    if any(type(x) is not int or x<1 for x in (max_members,max_bytes,max_member_bytes)):
        raise SafeError('positive synthetic bounds required')

def _claim_alias(name,aliases):
    parts=name.split('/')
    for i in range(1,len(parts)+1):
        prefix='/'.join(parts[:i]);key=unicodedata.normalize('NFC',prefix).casefold()
        if key in aliases and aliases[key]!=prefix:raise SafeError('portable member path alias refused')
        aliases[key]=prefix

def _hash(stream):
    result=hashlib.sha256()
    for chunk in iter(lambda:stream.read(1024*1024),b''):result.update(chunk)
    return result.hexdigest()

def _publish(stage,target):
    """Atomic no-replace file or directory publication on supported platforms."""
    libc=ctypes.CDLL(None,use_errno=True)
    if sys.platform=='darwin':
        fn=libc.renamex_np;fn.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint]
        result=fn(os.fsencode(stage),os.fsencode(target),4)  # RENAME_EXCL
    elif sys.platform.startswith('linux') and hasattr(libc,'renameat2'):
        fn=libc.renameat2;fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        result=fn(-100,os.fsencode(stage),-100,os.fsencode(target),1)  # AT_FDCWD, RENAME_NOREPLACE
    else:raise SafeError('atomic no-replace publication unavailable on this platform')
    if result!=0: raise SafeError('atomic publication refused') from OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))

def create_synthetic(source,archive,*,max_members=DEFAULT_MEMBERS,max_bytes=DEFAULT_BYTES,max_member_bytes=DEFAULT_BYTES):
    """Caller supplies generated synthetic fixtures only; never pass live state."""
    _limits(max_members,max_bytes,max_member_bytes)
    source=safe_path(source);archive=safe_path(archive)
    if overlaps(source,archive) or archive.exists():raise SafeError('fresh archive outside fixture root required')
    if not source.is_dir():raise SafeError('synthetic fixture directory required')
    paths=[];total=len(MARKER);device=source.stat().st_dev;aliases={}
    _claim_alias(MARKER_NAME,aliases)
    if total>max_bytes or total>max_member_bytes:raise SafeError('synthetic marker size bound exceeded')
    def walk(directory):
        nonlocal total
        with os.scandir(directory) as children:
            for child in sorted(children,key=lambda c:c.name):
                path=Path(child.path);info=path.lstat();name=path.relative_to(source).as_posix()
                relative(name);_claim_alias(name,aliases)
                if name==MARKER_NAME:raise SafeError('reserved synthetic marker name')
                if info.st_dev!=device or path.is_mount() or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    raise SafeError('unsupported synthetic fixture resource')
                if stat.S_ISREG(info.st_mode):
                    if info.st_nlink!=1:raise SafeError('hardlinked synthetic fixture refused')
                    total+=info.st_size
                    if info.st_size>max_member_bytes or total>max_bytes:raise SafeError('synthetic size bound exceeded')
                paths.append((path,name,info))
                if len(paths)+1>max_members:raise SafeError('synthetic member bound exceeded')
                if stat.S_ISDIR(info.st_mode):walk(path)
    walk(source)
    temporary=None
    try:
        fd,temporary=tempfile.mkstemp(prefix='.trasporto-archive-',dir=archive.parent)
        with os.fdopen(fd,'w+b') as output:
            with tarfile.open(fileobj=output,mode='w',format=tarfile.PAX_FORMAT) as tar:
                marker=tarfile.TarInfo(MARKER_NAME);marker.size=len(MARKER);marker.mode=0o600
                tar.addfile(marker,io.BytesIO(MARKER))
                for path,name,info in paths:
                    member=tarfile.TarInfo(name);member.mode=0o700 if stat.S_ISDIR(info.st_mode) else 0o600
                    if stat.S_ISDIR(info.st_mode):member.type=tarfile.DIRTYPE;tar.addfile(member)
                    else:
                        member.size=info.st_size
                        # lstat again and O_NOFOLLOW narrow replacement races in private fixture trees.
                        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
                            current=os.fstat(stream.fileno())
                            if (current.st_ino,current.st_dev,current.st_size,current.st_mtime_ns)!=(info.st_ino,info.st_dev,info.st_size,info.st_mtime_ns):
                                raise SafeError('fixture changed during archive creation')
                            tar.addfile(member,stream)
            output.flush();os.fsync(output.fileno());output.seek(0);trusted=_hash(output)
        os.link(temporary,archive)  # Atomic no-clobber file publication.
        return trusted
    except (OSError,tarfile.TarError) as exc:raise SafeError('synthetic archive creation failed') from exc
    finally:
        if temporary is not None:Path(temporary).unlink(missing_ok=True)

def extract_synthetic(archive,destination,*,trusted_digest,forbidden_roots,max_members=DEFAULT_MEMBERS,max_bytes=DEFAULT_BYTES,max_member_bytes=DEFAULT_BYTES):
    """Verify an externally trusted digest, extract privately, publish atomically."""
    _limits(max_members,max_bytes,max_member_bytes)
    archive=safe_path(archive);destination=safe_path(destination)
    if destination.exists() or destination==destination.parent:raise SafeError('fresh destination required')
    if not isinstance(forbidden_roots,(list,tuple)) or not forbidden_roots:
        raise SafeError('explicit forbidden live roots required')
    if any(overlaps(destination,safe_path(root)) for root in forbidden_roots):raise SafeError('live-root containment refused')
    if overlaps(destination,archive):raise SafeError('archive and destination overlap')
    if not isinstance(trusted_digest,str) or len(trusted_digest)!=64:raise SafeError('explicit trusted digest required')
    stage=None
    try:
        with open(archive,'rb') as stream:
            size=os.fstat(stream.fileno()).st_size
            if size>max_bytes+max_members*4096+10240:raise SafeError('archive input size bound exceeded')
            if _hash(stream)!=trusted_digest:raise SafeError('trusted archive digest mismatch')
            if size<1024 or size%512:raise SafeError('incomplete synthetic archive blocks')
            stream.seek(-1024,os.SEEK_END)
            if stream.read()!=bytes(1024):raise SafeError('synthetic archive end blocks required')
            stream.seek(0)
            stage=Path(tempfile.mkdtemp(prefix='.trasporto-stage-',dir=destination.parent))
            seen=set();aliases={};total=0;count=0
            with tarfile.open(fileobj=stream,mode='r:') as tar:
                for member in tar:
                    count+=1
                    if count>max_members:raise SafeError('synthetic member bound exceeded')
                    name=member.name
                    relative(name);_claim_alias(name,aliases)
                    if name in seen:raise SafeError('duplicate synthetic member')
                    seen.add(name)
                    if member.sparse is not None or any('sparse' in key.lower() for key in member.pax_headers):
                        raise SafeError('sparse member refused')
                    if not (member.isfile() or member.isdir()) or member.linkname:
                        raise SafeError('unsupported synthetic member type')
                    if member.size<0 or member.size>max_member_bytes:raise SafeError('synthetic member size bound exceeded')
                    total+=member.size
                    if total>max_bytes:raise SafeError('synthetic expanded size bound exceeded')
                    if count==1:
                        if name!=MARKER_NAME or not member.isfile() or member.size!=len(MARKER):raise SafeError('synthetic marker required')
                        data=tar.extractfile(member)
                        if data is None or data.read()!=MARKER:raise SafeError('invalid synthetic marker')
                        continue
                    if name==MARKER_NAME:raise SafeError('duplicate synthetic marker')
                    target=stage/name
                    target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                    if member.isdir():
                        if member.size:raise SafeError('directory payload refused')
                        target.mkdir(mode=0o700,exist_ok=True)
                    else:
                        data=tar.extractfile(member)
                        if data is None:raise SafeError('missing synthetic payload')
                        with open(target,'xb') as output:
                            os.chmod(target,0o600)
                            remaining=member.size
                            while remaining:
                                chunk=data.read(min(remaining,1024*1024))
                                if not chunk:raise SafeError('truncated synthetic payload')
                                output.write(chunk);remaining-=len(chunk)
                            output.flush();os.fsync(output.fileno())
            if count==0:raise SafeError('synthetic marker required')
        _publish(stage,destination);stage=None
        return destination
    except (OSError,tarfile.TarError,EOFError) as exc:raise SafeError('synthetic extraction failed') from exc
    finally:
        if stage is not None:shutil.rmtree(stage)
