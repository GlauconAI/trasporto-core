"""Canonical documents and local filesystem safety; hashes are not authentication."""
import hashlib
import copy
import time
import json
import os
import re
import stat
import unicodedata
from pathlib import Path, PurePosixPath

class SafeError(ValueError):
    """A concise error that never embeds an input document."""

def _deadline_check(deadline):
    if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')

def iter_deadline(values,deadline):
    iterator=iter(values)
    while True:
        _deadline_check(deadline)
        try:value=next(iterator)
        except StopIteration:return
        _deadline_check(deadline);yield value;_deadline_check(deadline)

def canonical(value,*,_deadline=None):
    _deadline_check(_deadline)
    try:
        if _deadline is None:
            return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
        iterator=iter(json.JSONEncoder(sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).iterencode(value));parts=[]
        while True:
            _deadline_check(_deadline)
            try:part=next(iterator)
            except StopIteration:break
            _deadline_check(_deadline);parts.append(part)
        result=''.join(parts).encode('utf-8');_deadline_check(_deadline);return result
    except SafeError:raise
    except (ValueError,TypeError) as exc:
        raise SafeError('document is not canonical JSON') from exc

def bytes_digest(value,*,_deadline=None):
    _deadline_check(_deadline);result=hashlib.sha256(value).hexdigest();_deadline_check(_deadline);return result

def digest(value,*,_deadline=None):
    return bytes_digest(canonical(value,_deadline=_deadline),_deadline=_deadline)

def json_copy(value,*,_deadline=None):
    if _deadline is None:return copy.deepcopy(value)
    _deadline_check(_deadline)
    if type(value) is dict:
        result={}
        for key,item in value.items():
            _deadline_check(_deadline);result[json_copy(key,_deadline=_deadline)]=json_copy(item,_deadline=_deadline)
    elif type(value) in (list,tuple):
        result=[]
        for item in value:result.append(json_copy(item,_deadline=_deadline))
        if type(value) is tuple:result=tuple(result)
    elif type(value) in (str,int,float,bool,type(None)):result=value
    else:raise SafeError('invalid-schema')
    _deadline_check(_deadline);return result

def identifier(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',value):
        raise SafeError('invalid identifier')
    return value

def fields(value,required,optional=()):
    if not isinstance(value,dict) or set(value)-set(required)-set(optional) or set(required)-set(value):
        raise SafeError('invalid or unknown document fields')

def relative(value):
    if (not isinstance(value,str) or not value or '\\' in value or '\x00' in value
            or any(x in ('','.','..') for x in value.split('/')) or value.startswith('/')):
        raise SafeError('unsafe relative path')
    return PurePosixPath(value)

def _lexical_path(value):
    if not isinstance(value,(str,os.PathLike)):
        raise SafeError('explicit absolute path required')
    raw=os.fspath(value)
    # POSIX preserves a double leading slash with implementation-defined
    # semantics. Refuse repeated separators rather than treating // as /.
    if (not isinstance(raw,str) or not raw or not os.path.isabs(raw)
            or '\x00' in raw or '//' in raw
            or any(x in ('.','..') for x in raw.split('/'))):
        raise SafeError('explicit normalized absolute path required')
    return Path(raw)

def _inspected_path(value,*,_deadline=None):
    """Existing inode anchors plus untouched missing suffix; no link resolution.

    Only ENOENT establishes a missing suffix. Permission, non-directory and
    other unknown lookup failures refuse comparison instead of falling back to
    lexical containment. lstat happens from root downward, before any use of
    filesystem identity, so no symlink ancestor is knowingly traversed.
    """
    _deadline_check(_deadline);path=_lexical_path(value)
    components=path.parts[1:]
    anchors=[];current=Path(path.anchor);missing=False
    for depth in iter_deadline(range(len(components)+1),_deadline):
        if depth:current=current/components[depth-1]
        if missing:continue
        try:info=current.lstat()
        except FileNotFoundError:
            missing=True;continue
        except OSError:raise SafeError('cannot safely inspect path ancestor') from None
        _deadline_check(_deadline)
        if stat.S_ISLNK(info.st_mode):raise SafeError('symlink ancestor refused')
        if depth<len(components) and not stat.S_ISDIR(info.st_mode):
            raise SafeError('non-directory path ancestor refused')
        anchors.append((depth,(info.st_dev,info.st_ino)))
    if not anchors:raise SafeError('existing filesystem identity anchor required')
    return path,components,anchors

def safe_path(value,*,_deadline=None):
    return _inspected_path(value,_deadline=_deadline)[0]

def _relations(a,b,*,portable=True,_deadline=None):
    """Conservative directed containment anchored in real filesystem identity.

    Common inode ancestors identify aliases with unrelated spellings. Remaining
    By default remaining components, including missing suffixes, are compared
    with portable NFC / casefold semantics. This deliberately refuses ambiguous case/Unicode
    namespaces even on a case-sensitive filesystem. It is not a race-proof
    kernel sandbox; callers own and protect the ancestor directories.
    """
    _,left,left_anchors=_inspected_path(a,_deadline=_deadline)
    _,right,right_anchors=_inspected_path(b,_deadline=_deadline)
    if portable:
        left=tuple(unicodedata.normalize('NFC',part).casefold() for part in iter_deadline(left,_deadline))
        right=tuple(unicodedata.normalize('NFC',part).casefold() for part in iter_deadline(right,_deadline))
    common=False;left_contains=False;right_contains=False
    for left_depth,left_identity in iter_deadline(left_anchors,_deadline):
        for right_depth,right_identity in iter_deadline(right_anchors,_deadline):
            if left_identity!=right_identity:continue
            common=True
            ltail=left[left_depth:];rtail=right[right_depth:]
            if len(ltail)<=len(rtail) and rtail[:len(ltail)]==ltail:left_contains=True
            if len(rtail)<=len(ltail) and ltail[:len(rtail)]==rtail:right_contains=True
    if not common:raise SafeError('cannot establish common filesystem identity')
    return left_contains,right_contains

def contains(parent,child,*,strict=False,_deadline=None):
    # Positive authorization needs actual shared identity with exact remaining
    # suffixes. Merely potential portable aliases are only exclusion evidence.
    forward,reverse=_relations(parent,child,portable=False,_deadline=_deadline)
    return forward and (not strict or not reverse)

def same_location(a,b,*,_deadline=None):
    forward,reverse=_relations(a,b,_deadline=_deadline)
    return forward and reverse

def overlaps(a,b,*,_deadline=None):
    forward,reverse=_relations(a,b,_deadline=_deadline)
    return forward or reverse

def fresh_directory(path):
    path=safe_path(path)
    try:
        path.mkdir(mode=0o700)
    except OSError as exc:
        raise SafeError('fresh output directory required') from exc
    return path

def read_json(path,max_bytes=8*1024*1024,*,_deadline=None):
    _deadline_check(_deadline)
    def pairs(items):
        result={}
        for key,value in items:
            _deadline_check(_deadline)
            if key in result: raise SafeError('duplicate JSON field')
            result[key]=value
        return result
    try:
        with open(safe_path(path,_deadline=_deadline),'rb') as stream:
            data=stream.read(max_bytes+1);_deadline_check(_deadline)
        if len(data)>max_bytes: raise SafeError('JSON size limit exceeded')
        result=json.loads(data,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(SafeError('nonfinite JSON value')));_deadline_check(_deadline);return result
    except (OSError,UnicodeError,json.JSONDecodeError) as exc:
        raise SafeError('cannot read valid JSON document') from exc

def exclusive_json(path,value,*,_deadline=None):
    _deadline_check(_deadline)
    path=safe_path(path,_deadline=_deadline)
    data=canonical(value,_deadline=_deadline)+b'\n';_deadline_check(_deadline)
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    except OSError as exc:
        raise SafeError('operation file already exists or cannot be created') from exc
    created=os.fstat(fd);identity=(created.st_dev,created.st_ino)
    try:
        with os.fdopen(fd,'wb') as stream:
            _deadline_check(_deadline);stream.write(data);_deadline_check(_deadline);stream.flush();_deadline_check(_deadline);os.fsync(stream.fileno());_deadline_check(_deadline)
    except BaseException:
        if _deadline is None:path.unlink(missing_ok=True)
        elif time.monotonic()<_deadline:
            try:
                current=path.lstat()
                if stat.S_ISREG(current.st_mode) and current.st_nlink==1 and (current.st_dev,current.st_ino)==identity:path.unlink()
            except OSError:pass
        # Exhausted or replaced outputs remain for conservative owned/unknown
        # retention. Never unlink a later writer's path on a deadline exception.
        raise
