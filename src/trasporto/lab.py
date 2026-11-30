"""Single-host generated-fixture laboratory; never a live backup executor.

Only fixed version queries and official backup create/verify/restore are run.
The command-plan adapter remains separate and has no execution behavior.
"""
from contextlib import closing
import os
import re
import shutil
import sqlite3
from pathlib import Path
from .integrity import SafeError, contains, digest, exclusive_json, fresh_directory, relative, safe_path
from .transport import _bounds, _executable, _metadata, _run, _version, seal_file, unseal_file

VERSION='2026.10.5'
PROFILE='trasporto-lab'
DEFAULT_ARCHIVE_BYTES=64*1024*1024

def _mkdir(path):path.mkdir(mode=0o700);return path

def _write(path,data):
    with open(path,'xb') as stream:
        os.chmod(path,0o600);stream.write(data)

def _environment(root,state,config,executable):
    # Construct from nothing: no remote endpoints, tokens, NODE_OPTIONS, user
    # plugin settings or live HOME/config can reach any child through inheritance.
    return {'HOME':str(root/'home'),'OPENCLAW_HOME':str(root/'home'),
            'OPENCLAW_STATE_DIR':str(state),'OPENCLAW_CONFIG_PATH':str(config),
            'XDG_CONFIG_HOME':str(root/'home'/'config'),'XDG_STATE_HOME':str(root/'home'/'state'),
            'XDG_CACHE_HOME':str(root/'home'/'cache'),'TMPDIR':str(root/'tmp'),
            'PATH':str(executable.parent)+os.pathsep+os.defpath,'LANG':'C.UTF-8','TZ':'UTC'}

def _json_result(path,max_bytes):
    from .integrity import read_json
    result=read_json(path,max_bytes=max_bytes)
    if not isinstance(result,dict):raise SafeError('official backup returned invalid result')
    return result

def _command(executable,args,name,root,env,timeout,max_bytes):
    output=root/'receipts'/(name+'.json')
    _run([*executable,'--profile',PROFILE,'backup',*args],output,timeout=timeout,max_bytes=max_bytes,env=env,cwd=root)
    return _json_result(output,max_bytes)

def _require_ok(value):
    if value.get('ok') is not True or value.get('runtimeVersion')!=VERSION:
        raise SafeError('official backup verification or restore refused')

def _assets(created,state,workspace,archive):
    if (created.get('verified') is not True or created.get('onlyConfig') is not False
            or created.get('includeWorkspace') is not True or created.get('archivePath')!=str(archive)):
        raise SafeError('official full backup confirmation required')
    assets=created.get('assets')
    if not isinstance(assets,list) or len(assets)!=2:raise SafeError('exact generated backup assets required')
    result={}
    for a in assets:
        if not isinstance(a,dict) or a.get('kind') not in ('state','workspace') or a['kind'] in result:
            raise SafeError('invalid official generated asset mapping')
        expected=state if a['kind']=='state' else workspace
        if a.get('sourcePath')!=str(expected):raise SafeError('official backup source binding mismatch')
        name=relative(a.get('archivePath'));result[a['kind']]=name
    if set(result)!= {'state','workspace'}:raise SafeError('generated backup coverage incomplete')
    left,right=result['state'].parts,result['workspace'].parts
    if left[:len(right)]==right or right[:len(left)]==left:raise SafeError('official asset mapping overlap refused')
    return result

def _database_check(path,expected):
    path=safe_path(path)
    _metadata(path,DEFAULT_ARCHIVE_BYTES)
    # Read-only connection; never open a production database or modify schema.
    try:
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
            integrity=db.execute('PRAGMA integrity_check').fetchall()
            records=db.execute('SELECT id,value FROM fixture_records ORDER BY id').fetchall()
        if integrity!=[('ok',)] or records!=expected:raise SafeError('generated SQLite integrity or logical records mismatch')
    except sqlite3.Error:raise SafeError('generated SQLite verification failed') from None

def run_lab(output,*,openclaw_executable,age_executable,age_keygen_executable,node_executable=None,
            timeout=120,max_archive_bytes=DEFAULT_ARCHIVE_BYTES,max_command_bytes=1024*1024):
    """Generate all inputs in one fresh private root; retain protected evidence.

    No input profile/config/archive can be supplied. Returned metadata is bounded
    and path-free; private detailed receipts and disposable plaintext remain in
    the explicit output root. This is not secure erasure or production adoption.
    """
    _bounds(max_archive_bytes,max_command_bytes,timeout)
    if max_command_bytes>8*1024*1024:raise SafeError('command result bound too large')
    openclaw=_executable(openclaw_executable);age=_executable(age_executable);keygen=_executable(age_keygen_executable)
    node=_executable(node_executable) if node_executable is not None else None
    prefix=([node] if node is not None else [])+[openclaw]
    candidate=safe_path(output)
    if any(contains(candidate,p) for p in prefix+[age,keygen]):raise SafeError('lab output overlaps executable')
    try:
        if shutil.disk_usage(candidate.parent).free<8*max_archive_bytes:raise SafeError('insufficient lab fixture free space')
    except OSError:raise SafeError('cannot establish laboratory free space') from None
    root=fresh_directory(candidate)
    for name in ('home','tmp','state','workspace','keys','ciphertext','receipts','restoration'):_mkdir(root/name)
    for name in ('config','state','cache'):_mkdir(root/'home'/name)
    state=root/'state';workspace=root/'workspace';config=state/'openclaw.json'
    env=_environment(root,state,config,openclaw)
    try:
        version=root/'receipts'/'openclaw-version'
        _run([*prefix,'--profile',PROFILE,'--version'],version,timeout=timeout,max_bytes=256,env=env,cwd=root)
        # Branding and an optional build hash may accompany the exact release.
        value=version.read_text('ascii').strip()
        if not re.fullmatch(r'(?:OpenClaw\s+)?2026\.10\.5(?:\s+\([0-9a-f]+\))?',value):
            raise SafeError('unsupported OpenClaw version')
        _version(age,root/'tmp',timeout,env=env,cwd=root)
        _version(keygen,root/'tmp',timeout,env=env,cwd=root)
        cfg={'gateway':{'mode':'local'},'agents':{'defaults':{'workspace':str(workspace)},'entries':{'demo':{}}}}
        exclusive_json(config,cfg)
        _write(workspace/'fixture 空.txt',b'Generated workspace fixture only.\n')
        dbpath=state/'fixture.sqlite';records=[(1,'generated alpha'),(2,'generated beta')]
        with closing(sqlite3.connect(dbpath)) as db:
            with db:
                db.execute('CREATE TABLE fixture_records (id INTEGER PRIMARY KEY,value TEXT NOT NULL)')
                db.executemany('INSERT INTO fixture_records VALUES (?,?)',records)
        dbpath.chmod(0o600);_database_check(dbpath,records)
        # Close SQLite before invoking upstream: this deliberately exercises an
        # opaque, closed fixture, not official production DB/session semantics.
        expected={name:_metadata(path,max_archive_bytes) for name,path in
                  (('config',config),('workspace',workspace/'fixture 空.txt'),('sqlite',dbpath))}
        archive=root/'official-backup.tar.gz'
        created=_command(prefix,['create','--output',str(archive),'--verify','--json'],'create',root,env,timeout,max_command_bytes)
        assets=_assets(created,state,workspace,archive)
        archive.chmod(0o600);_metadata(archive,max_archive_bytes)
        verified=_command(prefix,['verify',str(archive),'--json'],'verify-original',root,env,timeout,max_command_bytes);_require_ok(verified)
        key=root/'keys'/'identity'
        _run([keygen,'-o',key],root/'receipts'/'keygen-output',timeout=timeout,max_bytes=1024,env=env,cwd=root)
        key.chmod(0o600)
        if key.stat().st_size>4096:raise SafeError('generated key size bound exceeded')
        try:
            recipients=[line.removeprefix('# public key: ') for line in key.read_text('ascii').splitlines() if line.startswith('# public key: ')]
        except UnicodeError:raise SafeError('invalid generated native identity') from None
        if len(recipients)!=1:raise SafeError('generated native recipient required')
        plan={'schema':1,'mode':'generated-official-lab','fixture_classes':list(expected),'archive':_metadata(archive,max_archive_bytes)}
        exclusive_json(root/'receipts'/'lab-plan.json',plan);bindings={'operation':'generated-lab','generation':'one','plan_digest':digest(plan)}
        cipher=root/'ciphertext'/'backup.age'
        seal=seal_file(archive,cipher,executable=age,recipient=recipients[0],**bindings,
                       max_input_bytes=max_archive_bytes,max_output_bytes=max_archive_bytes+1024*1024,timeout=timeout,environment=env)
        exclusive_json(root/'receipts'/'seal.json',seal)
        # Trust and expected bindings come directly from this controller's plan,
        # never by reading an untrusted sidecar receipt next to the ciphertext.
        trusted=digest(seal);decrypted=root/'decrypted-backup.tar.gz'
        unseal_file(cipher,decrypted,executable=age,identity=key,receipt=seal,trusted_receipt_digest=trusted,
                    expected_operation=bindings['operation'],expected_generation=bindings['generation'],expected_plan_digest=bindings['plan_digest'],
                    max_input_bytes=max_archive_bytes+1024*1024,max_output_bytes=max_archive_bytes,timeout=timeout,environment=env)
        verified2=_command(prefix,['verify',str(decrypted),'--json'],'verify-decrypted',root,env,timeout,max_command_bytes);_require_ok(verified2)
        target=root/'restoration'/'restored'
        restored=_command(prefix,['restore',str(decrypted),'--target',str(target),'--json'],'restore',root,env,timeout,max_command_bytes);_require_ok(restored)
        recovered_state=safe_path(target/assets['state']);recovered_workspace=safe_path(target/assets['workspace'])
        if not contains(target,recovered_state,strict=True) or not contains(target,recovered_workspace,strict=True):
            raise SafeError('restored asset outside fresh target')
        recovered={'config':recovered_state/'openclaw.json','workspace':recovered_workspace/'fixture 空.txt','sqlite':recovered_state/'fixture.sqlite'}
        for name,path in recovered.items():
            if _metadata(path,max_archive_bytes)!=expected[name]:raise SafeError('generated fixture byte identity failed')
        _database_check(recovered['sqlite'],records)
        report={'schema':1,'mode':'single-host-isolated-lab-only','openclaw_version':VERSION,'age_version':'1.3.2',
                'fixture_classes':['generated-config','generated-workspace','closed-synthetic-sqlite'],
                'sqlite_capture_mode':'closed-fixture-opaque','byte_identity':True,'sqlite_integrity':True,'sqlite_logical_records':len(records),
                'official_full_archive_verified':True,'encrypted_roundtrip':True,'service_commands_executed':False,
                'receipt_digest':trusted,'plaintext_retention':'protected disposable fixtures retained under explicit lab output; no secure-erasure claim',
                'unverified':['service','channel','multi-host','production-adoption','provider-session-semantics']}
        exclusive_json(root/'lab-report.json',report)
        return report
    except (OSError,UnicodeError,sqlite3.Error):raise SafeError('isolated laboratory refused') from None
