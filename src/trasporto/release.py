"""Local tracked-file allowlist export. This scanner is not exhaustive security.

No history export, network call, push, checkout, archive hook or git filter.
Read working-tree bytes, scan those exact bytes, then export the same snapshot.
"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from .integrity import SafeError,canonical,digest,exclusive_json,overlaps,safe_path,relative,same_location
from .archive import _publish
import hashlib

ROOT_FILES={'README.md','LICENSE','SECURITY.md','CONTRIBUTING.md','pyproject.toml','.gitignore','MANIFEST.in'}
DOC_FILES={'docs/specification.md','docs/implementation-plan.md','docs/data-plane-specification.md','docs/data-plane-plan.md','docs/authority-specification.md','docs/authority-plan.md','docs/authority-store-specification.md','docs/authority-store-plan.md','docs/guard-specification.md','docs/guard-plan.md'}
DOC_FILES.update({'docs/capture-specification.md','docs/capture-plan.md'})
DOC_FILES.update({'docs/restore-specification.md','docs/restore-plan.md'})
DOC_FILES.update({'docs/relocation-environment-materialization-specification.md','docs/relocation-implementation-plan.md'})
DOC_FILES.update({'docs/compatibility.md','docs/operator-guide.md',
                  'docs/requirements-coverage.md','docs/release-guide.md'})
CAPTURE_SCHEMA_FILES={'src/trasporto/schemas/native-generation.schema.json', 'src/trasporto/schemas/capture-plan.schema.json', 'src/trasporto/schemas/native-verification.schema.json', 'src/trasporto/schemas/source-inventory.schema.json', 'src/trasporto/schemas/quarantine-target-proof.schema.json', 'src/trasporto/schemas/quarantine-projection-verification.schema.json', 'src/trasporto/schemas/capture-set.schema.json', 'src/trasporto/schemas/capture-common.schema.json', 'src/trasporto/schemas/capture-policy.schema.json', 'src/trasporto/schemas/quarantine-projection.schema.json', 'src/trasporto/schemas/capture-profile.schema.json', 'src/trasporto/schemas/layer-manifest.schema.json', 'src/trasporto/schemas/coverage-report.schema.json'}
CAPTURE_SCHEMA_FILES.update({'src/trasporto/schemas/projection-context.schema.json', 'src/trasporto/schemas/git-readback.schema.json', 'src/trasporto/schemas/restore-input.schema.json', 'src/trasporto/schemas/restore-plan.schema.json', 'src/trasporto/schemas/restore-receipt.schema.json', 'src/trasporto/schemas/peak-space.schema.json', 'src/trasporto/schemas/transfer-set.schema.json', 'src/trasporto/schemas/git-restore.schema.json', 'src/trasporto/schemas/restore-common.schema.json', 'src/trasporto/schemas/restore-policy.schema.json'})
CAPTURE_SCHEMA_FILES.add('src/trasporto/schemas/s06-common.schema.json')
EXAMPLE_FILES={'examples/deployment.json'}
PATTERNS=(
    r'/(?:Users|home)/[^\s"\'<>]+',
    r'[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/]',
    r'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----',
    r'\bAGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}\b',
    r'\bsk-[A-Za-z0-9_-]{12,}',
    r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b',
    r'\bgh[pousr]_[A-Za-z0-9]{20,}',
    r'\b[0-9]{7,12}:[A-Za-z0-9_-]{25,}\b',
    r'(?i)(?:api[_-]?key|secret|password|token)["\']?\s*[:=]\s*["\'][^"\'\s]{8,}["\']',
)

def _allowed(name):
    path=relative(name)
    if name in ROOT_FILES|DOC_FILES|EXAMPLE_FILES|CAPTURE_SCHEMA_FILES|{'.github/workflows/ci.yml'}:return True
    return (path.parent.as_posix() in ('src/trasporto','tests') and path.suffix=='.py' and not path.name.startswith('.'))

def _git(repo,*args):
    try:
        result=subprocess.run(['git','-C',str(repo),*args],capture_output=True,check=True,timeout=10)
        return result.stdout
    except (OSError,subprocess.SubprocessError):raise SafeError('cannot inspect local tracked public tree') from None

def _scan(name,data,forbidden_terms):
    if not _allowed(name):raise SafeError('tracked path outside public allowlist')
    # Binary/database/archive artifacts fail even if deceptively renamed as source.
    try:text=data.decode('utf-8')
    except UnicodeError:raise SafeError('non-text public artifact refused') from None
    if '\x00' in text or text.startswith('SQLite format 3') or any(re.search(pattern,text) for pattern in PATTERNS):
        raise SafeError('private content or credential pattern refused')
    if any(term.casefold() in text.casefold() or term.casefold() in name.casefold() for term in forbidden_terms):
        raise SafeError('operator-forbidden identifier refused')
    for address in re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',text):
        if not address.lower().endswith('.invalid'):raise SafeError('non-placeholder email identifier refused')

def check_release(repository,*,output=None,forbidden_terms=()):
    repo=safe_path(repository)
    if not isinstance(forbidden_terms,(list,tuple)) or any(not isinstance(x,str) or not x for x in forbidden_terms):
        raise SafeError('invalid operator-forbidden terms')
    if not repo.is_dir():raise SafeError('explicit repository root required')
    top=_git(repo,'rev-parse','--show-toplevel').decode('utf-8').strip()
    if not same_location(top,repo):raise SafeError('repository root required, not a subdirectory')
    try:names=_git(repo,'ls-files','-z','--cached').decode('utf-8').split('\x00')
    except UnicodeError:raise SafeError('invalid tracked filename') from None
    names=sorted(set(name for name in names if name))
    if not names or len(names)>1000:raise SafeError('public file count bound exceeded or empty repository')
    snapshot={};records=[];total=0
    for name in names:
        if not _allowed(name):raise SafeError('tracked path outside public allowlist')
        path=safe_path(repo/name)
        try:
            info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>8*1024*1024:
                raise SafeError('unsupported public file type or size')
            with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:data=stream.read(8*1024*1024+1)
        except OSError:raise SafeError('cannot safely read public artifact') from None
        total+=len(data)
        if len(data)>8*1024*1024 or total>64*1024*1024:raise SafeError('public content size bound exceeded')
        _scan(name,data,forbidden_terms);snapshot[name]=data
        records.append({'path':name,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()})
    manifest={'schema':1,'files':records}
    if output is not None:
        destination=safe_path(output)
        if destination.exists() or overlaps(destination,repo):raise SafeError('fresh export outside repository required')
        stage=None
        try:
            stage=Path(tempfile.mkdtemp(prefix='.trasporto-export-',dir=destination.parent))
            for name,data in snapshot.items():
                path=stage/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as stream:stream.write(data)
            exclusive_json(stage/'RELEASE-MANIFEST.json',manifest)
            _publish(stage,destination);stage=None
        except OSError:raise SafeError('local public export failed') from None
        finally:
            if stage is not None:shutil.rmtree(stage)
    return {'checked':True,'files':len(records),'manifest':manifest,'digest':digest(manifest),
            'notice':'Local allowlist/secret-pattern check is not exhaustive; no history exported and nothing published.'}
