"""Narrow schema2 quarantine SQLite engine; not official OpenClaw DB support.

Only DELETE journal sources are supported. Namespace exclusion is supplied by
an operator-owned guard; this does not defend against a hostile same-UID owner.
Every operation uses a short-lived worker and a sampled RSS/deadline watchdog.
"""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import time
from .integrity import SafeError,canonical,digest,bytes_digest,_deadline_check,iter_deadline,fields,safe_path,contains,overlaps,exclusive_json,read_json
from .transport import _metadata,_regular

PROVIDER_ID='trasporto-quarantine-sqlite-v1'
SCHEMA_SQL={
'quarantined_databases':'''CREATE TABLE quarantined_databases (
      path TEXT NOT NULL PRIMARY KEY,
      kind TEXT NOT NULL,
      reason TEXT NOT NULL,
      quarantined_at INTEGER NOT NULL,
      writer_app_version TEXT,
      verified_generation TEXT
    ) STRICT''',
'agent_integrity_verifications':'''CREATE TABLE agent_integrity_verifications (
      path TEXT NOT NULL PRIMARY KEY, dev TEXT NOT NULL, ino TEXT NOT NULL,
      app_version TEXT NOT NULL, verified_at INTEGER NOT NULL,
      clean_close INTEGER NOT NULL CHECK (clean_close IN (0, 1))
    ) STRICT'''}
COLUMNS={'quarantined_databases':(('path','TEXT',1,1),('kind','TEXT',1,0),('reason','TEXT',1,0),('quarantined_at','INTEGER',1,0),('writer_app_version','TEXT',0,0),('verified_generation','TEXT',0,0)),
'agent_integrity_verifications':(('path','TEXT',1,1),('dev','TEXT',1,0),('ino','TEXT',1,0),('app_version','TEXT',1,0),('verified_at','INTEGER',1,0),('clean_close','INTEGER',1,0))}
def _sql(value):return ' '.join(value.split())
SCHEMA_CONTRACT=digest({'provider':PROVIDER_ID,'schema':2,'sql':{k:_sql(v) for k,v in SCHEMA_SQL.items()},'columns':COLUMNS,'application_id':0,'encoding':'UTF-8'})

def _budgets(b,*,deadline=None):
    from .layers import validate
    validate('Budget',b,_deadline=deadline,_capture=True)
    if b['deadline_seconds']>3600 or b['max_command_bytes']>8*1024*1024 or b['max_row_bytes']>b['max_memory_bytes']//4:raise SafeError('budget-exceeded')
    return b

def _directory_sync(path,*,deadline=None):
    _deadline_check(deadline);fd=os.open(safe_path(path,_deadline=deadline),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:_deadline_check(deadline);os.fsync(fd);_deadline_check(deadline)
    finally:os.close(fd)

def _identity(path):
    from .inventory import physical_identity
    return physical_identity(path)

def _source(path,b,*,inspect_header=True,deadline=None):
    _deadline_check(deadline);path,info=_regular(path,deadline=deadline)
    if info.st_size>b['max_source_bytes'] or info.st_uid!=os.getuid():raise SafeError('budget-exceeded')
    for suffix in iter_deadline(('-wal','-shm','-journal'),deadline):
        if Path(str(path)+suffix).exists():raise SafeError('backend-refused')
    if not inspect_header:return path
    _deadline_check(deadline)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as f:header=f.read(100)
    _deadline_check(deadline)
    if len(header)<100 or header[:16]!=b'SQLite format 3\x00' or header[18:20]!=b'\x01\x01':raise SafeError('backend-refused')
    size=int.from_bytes(header[16:18],'big');size=65536 if size==1 else size
    if size not in (512,1024,2048,4096,8192,16384,32768,65536) or info.st_size>size*b['max_database_pages']:raise SafeError('budget-exceeded')
    return path

def _disable_extensions(con):
    """Keep extension loading disabled across Python SQLite build variants."""
    legacy=getattr(con,'enable_load_extension',None)
    if callable(legacy):
        legacy(False)
        return
    option=getattr(sqlite3,'SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION',None)
    setter=getattr(con,'setconfig',None);getter=getattr(con,'getconfig',None)
    if option is None or not callable(setter) or not callable(getter):raise SafeError('capability-unaccepted')
    setter(option,False)
    if getter(option) is not False:raise SafeError('capability-unaccepted')

def _connection(path,b,deadline):
    con=sqlite3.connect(path.as_uri()+'?mode=ro&cache=private',uri=True,timeout=b['busy_timeout_ms']/1000)
    _disable_extensions(con)
    con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,b['max_row_bytes'])
    con.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED,0)
    con.execute('PRAGMA query_only=ON')
    if con.execute('PRAGMA database_list').fetchall()!=[(0,'main',str(path))]:con.close();raise SafeError('path-unsafe')
    con.set_progress_handler(lambda: 1 if time.monotonic()>deadline else 0,1000)
    con.execute('BEGIN')
    return con

def _read_view(db,b,deadline):
    def tick():
        if time.monotonic()>deadline:raise SafeError('budget-exceeded')
    tick()
    if (db.execute('PRAGMA user_version').fetchone()[0],db.execute('PRAGMA application_id').fetchone()[0],db.execute('PRAGMA encoding').fetchone()[0],db.execute('PRAGMA journal_mode').fetchone()[0])!=(2,0,'UTF-8','delete'):raise SafeError('invalid-schema')
    pages=db.execute('PRAGMA page_count').fetchone()[0];page_size=db.execute('PRAGMA page_size').fetchone()[0]
    if pages>b['max_database_pages'] or pages*page_size>b['max_artifact_bytes']:raise SafeError('budget-exceeded')
    objects=db.execute('SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name').fetchall()
    expected=[('index','sqlite_autoindex_'+name+'_1',name,None) for name in sorted(SCHEMA_SQL)]+[('table',name,name,_sql(SCHEMA_SQL[name])) for name in sorted(SCHEMA_SQL)]
    normalized=[(t,n,tbl,_sql(sql) if sql else None) for t,n,tbl,sql in objects]
    if normalized!=expected:raise SafeError('invalid-schema')
    tables=db.execute('PRAGMA table_list').fetchall()
    wanted={('main',n,'table',6,0,1) for n in SCHEMA_SQL}|{('main','sqlite_schema','table',5,0,0),('temp','sqlite_temp_schema','table',5,0,0)}
    if set(tables)!=wanted:raise SafeError('invalid-schema')
    total_rows=0;total_bytes=0;receipts=[]
    for name in sorted(SCHEMA_SQL):
        xinfo=db.execute('PRAGMA table_xinfo('+name+')').fetchall()
        if xinfo!=[(n,col,typ,required,None,pk,0) for n,(col,typ,required,pk) in enumerate(COLUMNS[name])]:raise SafeError('invalid-schema')
        if db.execute('PRAGMA foreign_key_list('+name+')').fetchall():raise SafeError('invalid-schema')
        if db.execute('PRAGMA index_list('+name+')').fetchall()!=[(0,'sqlite_autoindex_'+name+'_1',1,'pk',0)]:raise SafeError('invalid-schema')
        if db.execute('PRAGMA index_xinfo(sqlite_autoindex_'+name+'_1)').fetchall()!=[(0,0,'path',0,'BINARY',1),(1,-1,None,0,'BINARY',0)]:raise SafeError('invalid-schema')
        h=hashlib.sha256();count=0
        for row in db.execute('SELECT * FROM '+name+' ORDER BY path COLLATE BINARY'):
            tick();count+=1;total_rows+=1
            if total_rows>b['max_rows']:raise SafeError('budget-exceeded')
            tagged=[];row_bytes=0
            for value,(_,typ,required,_) in zip(row,COLUMNS[name]):
                if value is None:
                    if required:raise SafeError('invalid-schema')
                    tagged.append(['null',None])
                elif typ=='TEXT' and type(value) is str:
                    raw=value.encode('utf-8');row_bytes+=len(raw);tagged.append(['text',raw.hex()])
                elif typ=='INTEGER' and type(value) is int:tagged.append(['integer',str(value)]);row_bytes+=8
                else:raise SafeError('invalid-schema')
            if name=='quarantined_databases' and (row[1] not in ('agent','state') or row[3]<0):raise SafeError('invalid-schema')
            if name=='agent_integrity_verifications' and (row[4]<0 or row[5] not in (0,1)):raise SafeError('invalid-schema')
            total_bytes+=row_bytes
            if row_bytes>b['max_row_bytes'] or total_bytes>b['max_source_bytes']:raise SafeError('budget-exceeded')
            h.update(canonical(tagged)+b'\n')
        receipts.append({'name':name,'rows':count,'typed_rows_digest':h.hexdigest()})
    if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA foreign_key_check').fetchall():raise SafeError('verification-failed')
    tick()
    return {'scope':'quarantine-schema2-all-rows','schema_digest':SCHEMA_CONTRACT,'tables':receipts,'checks':{k:True for k in ('integrity_ok','foreign_keys_empty','schema_ok','owner_binding_ok','content_readback_ok')}}

def _engine(source,target,b):
    deadline=time.monotonic()+b['deadline_seconds'];source=_source(safe_path(source),b);identity=_identity(source);steps=work=0;complete=False
    with closing(_connection(source,b,deadline)) as src:
        before=_read_view(src,b,deadline)
        if target is not None:
            target=safe_path(target)
            fd=os.open(target,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);initial=os.fstat(fd);os.close(fd)
            def progress(status,remaining,total):
                nonlocal steps,work,complete
                steps+=1;work+=b['pages_per_step']
                if status==sqlite3.SQLITE_DONE:complete=True
                if (time.monotonic()>deadline or steps>b['max_steps'] or work>b['max_page_work'] or total>b['max_database_pages'] or total*src.execute('PRAGMA page_size').fetchone()[0]>b['max_artifact_bytes']):raise SafeError('budget-exceeded')
            with closing(sqlite3.connect(target.as_uri()+'?mode=rw&cache=private',uri=True,timeout=b['busy_timeout_ms']/1000)) as dest:
                src.backup(dest,pages=b['pages_per_step'],progress=progress,sleep=min(b['busy_timeout_ms']/1000,0.05))
            after=target.lstat()
            if not complete or (initial.st_dev,initial.st_ino)!=(after.st_dev,after.st_ino) or after.st_nlink!=1:raise SafeError('verification-failed')
            with closing(_connection(target,b,deadline)) as verified:
                if _read_view(verified,b,deadline)!=before:raise SafeError('verification-failed')
        src.rollback()
    if _identity(source)!=identity:raise SafeError('source-drift')
    _source(source,b)
    return {'readback':before,'steps':steps,'page_work':work}

def _worker(source,target,b,result):
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_FSIZE,(b['max_artifact_bytes'],b['max_artifact_bytes']))
        resource.setrlimit(resource.RLIMIT_CPU,(b['deadline_seconds']+1,b['deadline_seconds']+1))
        value=_engine(source,target,b)
        exclusive_json(result,{'ok':True,'value':value})
    except BaseException as exc:
        code=str(exc) if type(exc) is SafeError and str(exc) in ('invalid-schema','budget-exceeded','verification-failed','source-drift','path-unsafe','backend-refused') else 'backend-refused'
        try:exclusive_json(result,{'ok':False,'code':code})
        except BaseException:pass

def _worker_environment(stage):
    # A fixed short-lived Python worker has no OpenClaw/default HOME access.
    return {'HOME':str(stage),'OPENCLAW_HOME':str(stage),'OPENCLAW_STATE_DIR':str(stage),
            'OPENCLAW_CONFIG_PATH':str(stage/'no-config.json'),'XDG_CONFIG_HOME':str(stage),
            'XDG_STATE_HOME':str(stage),'XDG_CACHE_HOME':str(stage),'TMPDIR':str(stage),
            'PATH':os.defpath,'LANG':'C.UTF-8','TZ':'UTC'}

def _run_worker(source,target,b,stage,*,deadline=None):
    from .capture_backends import run_bounded
    import sys,json
    b=_budgets(b,deadline=deadline);result=stage/'worker.json'
    program=("import sys,json;sys.path.insert(0,sys.argv[1]);"
             "from trasporto.quarantine import _worker;"
             "_worker(sys.argv[2],None if sys.argv[3]=='-' else sys.argv[3],json.loads(sys.argv[4]),sys.argv[5])")
    argv=[str(Path(sys.executable).resolve()),'-I','-B','-c',program,str(Path(__file__).resolve().parent.parent),str(source),str(target) if target is not None else '-',canonical(b,_deadline=deadline).decode(),str(result)]
    run_bounded(argv,stage/'worker-output',environment=_worker_environment(stage),cwd=stage,budgets=b,scratch_root=stage,deadline=deadline)
    value=read_json(result,max_bytes=b['max_command_bytes'],_deadline=deadline)
    if type(value) is not dict or type(value.get('ok')) is not bool:raise SafeError('backend-refused')
    if value['ok'] is not True:
        fields(value,('ok','code'))
        if value['code'] not in ('invalid-schema','budget-exceeded','verification-failed','source-drift','path-unsafe','backend-refused'):raise SafeError('backend-refused')
        raise SafeError(value['code'])
    fields(value,('ok','value'));return value['value']

def _stage(destination,b,*,deadline=None):
    destination=safe_path(destination,_deadline=deadline)
    if destination.exists() or any(Path(str(destination)+s).exists() for s in ('-wal','-shm','-journal')):raise SafeError('path-unsafe')
    parent=destination.parent;info=parent.lstat();_deadline_check(deadline)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid():raise SafeError('path-unsafe')
    free=shutil.disk_usage(parent).free;_deadline_check(deadline)
    if free<b['max_scratch_bytes']:raise SafeError('budget-exceeded')
    import tempfile
    _deadline_check(deadline);stage=Path(tempfile.mkdtemp(prefix='.trasporto-quarantine-',dir=parent));_deadline_check(deadline);stage.chmod(0o700);_deadline_check(deadline);return stage

def _cleanup(stage,identity,*,deadline=None):
    try:
        _deadline_check(deadline)
        if _identity(stage)!=identity:raise SafeError('cleanup-unknown')
        # No unknown worker path or preexisting entry is recursively removed.
        for path in iter_deadline(stage.iterdir(),deadline):
            if path.name not in ('worker.json','database.sqlite','worker-output','worker-output.failure.json') or not path.is_file() or path.is_symlink() or path.stat().st_uid!=os.getuid() or path.stat().st_nlink!=1:raise SafeError('cleanup-unknown')
        for path in iter_deadline(stage.iterdir(),deadline):path.unlink()
        _deadline_check(deadline);stage.rmdir();_deadline_check(deadline)
    except OSError:raise SafeError('cleanup-unknown') from None

def _publish(source,destination):
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    _directory_sync(source.parent);_directory_sync(destination.parent)
    os.link(source,destination,follow_symlinks=False)
    source.unlink();_directory_sync(destination.parent)
    if destination.stat().st_nlink!=1:raise SafeError('durability-unknown')

def capture(source,destination,*,trusted_source_root,expected_root_identity,expected_source_identity,release,budgets,namespace_guard):
    b=_budgets(budgets);source=safe_path(source);root=safe_path(trusted_source_root);destination=safe_path(destination)
    if release not in ('2026.10.5','2026.10.9') or not callable(namespace_guard):raise SafeError('capability-unaccepted')
    if source!=root/'openclaw-quarantine.sqlite' or _identity(root)!=expected_root_identity or _identity(source)!=expected_source_identity or overlaps(destination,root):raise SafeError('binding-mismatch')
    namespace_guard(root,expected_root_identity,'before-quarantine')
    # Do not open/close a raw source FD in the controller: POSIX close can
    # release another SQLite connection's process-scoped locks. The isolated
    # worker checks the header before opening its own pinned SQLite connection.
    source=_source(source,b,inspect_header=False)
    stage=_stage(destination,b);identity=_identity(stage)
    try:
        result=_run_worker(source,stage/'database.sqlite',b,stage)
        if _identity(root)!=expected_root_identity or _identity(source)!=expected_source_identity:raise SafeError('source-drift')
        namespace_guard(root,expected_root_identity,'after-quarantine')
        metadata=_metadata(stage/'database.sqlite',b['max_artifact_bytes'])
        _publish(stage/'database.sqlite',destination)
        return {'schema':'trasporto-quarantine-native-entry-v1','provider_id':PROVIDER_ID,'release':release,'schema_contract_digest':SCHEMA_CONTRACT,'artifact':metadata,'source_identity':expected_source_identity,'source_root_identity':expected_root_identity,'readback':result['readback'],'source_transaction_digest':digest(result['readback']),'page_work':result['page_work'],'steps':result['steps'],'transformation':'none-preserve-quarantine-schema2','state':'raw_audit_only','operational_ready':False,'activation_allowed':False,'writers_started':[]}
    except OSError:raise SafeError('durability-unknown') from None
    finally:_cleanup(stage,identity)

def describe(artifact,*,budgets,deadline=None):
    started=time.monotonic();_deadline_check(deadline);b=_budgets(budgets,deadline=deadline);deadline=started+b['deadline_seconds'] if deadline is None else min(deadline,started+b['deadline_seconds']);artifact=_source(safe_path(artifact,_deadline=deadline),b,deadline=deadline);stage=_stage(artifact.parent/('.verify-'+os.urandom(8).hex()),b,deadline=deadline);identity=_identity(stage)
    try:
        seconds=int(deadline-time.monotonic())
        if seconds<1:raise SafeError('budget-exceeded')
        allocated=dict(b,deadline_seconds=min(seconds,b['deadline_seconds']))
        result=_run_worker(artifact,None,allocated,stage,deadline=deadline)
        return {'schema':'trasporto-quarantine-artifact-description-v1','artifact':_metadata(artifact,b['max_artifact_bytes'],deadline=deadline),'readback':result['readback']}
    finally:_cleanup(stage,identity,deadline=deadline)

def verify(artifact,receipt,*,budgets):
    b=_budgets(budgets);deadline=time.monotonic()+b['deadline_seconds']
    from .capture import validate
    if type(receipt) is not dict:raise SafeError('invalid-schema')
    if receipt.get('schema')=='trasporto-quarantine-artifact-description-v1':fields(receipt,('schema','artifact','readback'))
    elif receipt.get('schema')=='trasporto-quarantine-native-entry-v1':
        fields(receipt,('schema','provider_id','release','schema_contract_digest','artifact','source_identity','source_root_identity','readback','source_transaction_digest','page_work','steps','transformation','state','operational_ready','activation_allowed','writers_started'))
        if (receipt['provider_id'],receipt['schema_contract_digest'],receipt['transformation'],receipt['state'],receipt['operational_ready'],receipt['activation_allowed'],receipt['writers_started'])!=(PROVIDER_ID,SCHEMA_CONTRACT,'none-preserve-quarantine-schema2','raw_audit_only',False,False,[]):raise SafeError('invalid-schema')
        if type(receipt['operational_ready']) is not bool or type(receipt['activation_allowed']) is not bool:raise SafeError('invalid-schema')
        if receipt['release'] not in ('2026.10.5','2026.10.9') or receipt['source_transaction_digest']!=digest(receipt['readback']):raise SafeError('binding-mismatch')
        for key in ('page_work','steps'):
            if type(receipt[key]) is not int or not 1<=receipt[key]<=b['max_page_work' if key=='page_work' else 'max_steps']:raise SafeError('invalid-schema')
    else:raise SafeError('invalid-schema')
    validate('Readback',receipt['readback'])
    fields(receipt['artifact'],('bytes','sha256'))
    validate('File',dict(receipt['artifact'],path='artifact.sqlite'))
    if _metadata(artifact,b['max_artifact_bytes'],deadline=deadline)!=receipt['artifact']:raise SafeError('verification-failed')
    seconds=int(deadline-time.monotonic())
    if seconds<1:raise SafeError('budget-exceeded')
    actual=describe(artifact,budgets=dict(b,deadline_seconds=min(seconds,b['deadline_seconds'])))
    if actual['readback']!=receipt['readback']:raise SafeError('verification-failed')
    return actual

def restore_raw(artifact,destination,receipt,*,budgets):
    b=_budgets(budgets);deadline=time.monotonic()+b['deadline_seconds']
    def remaining():
        seconds=int(deadline-time.monotonic())
        if seconds<1:raise SafeError('budget-exceeded')
        return dict(b,deadline_seconds=min(seconds,b['deadline_seconds']))
    verify(artifact,receipt,budgets=remaining());artifact=safe_path(artifact);destination=safe_path(destination)
    remaining()
    if overlaps(artifact,destination):raise SafeError('path-unsafe')
    stage=_stage(destination,b);identity=_identity(stage)
    try:
        result=_run_worker(artifact,stage/'database.sqlite',remaining(),stage)
        if result['readback']!=receipt['readback']:raise SafeError('verification-failed')
        verify(artifact,receipt,budgets=remaining());remaining();_publish(stage/'database.sqlite',destination)
        return {'artifact':_metadata(destination,b['max_artifact_bytes'],deadline=deadline),'readback':result['readback'],'state':'raw_audit_only','operational_ready':False,'activation_allowed':False,'writers_started':[]}
    except OSError:raise SafeError('durability-unknown') from None
    finally:_cleanup(stage,identity)

class QuarantineCaptureBackend:
    provider_id=PROVIDER_ID
    def __init__(self,*,trusted_source_root,expected_root_identity,expected_source_identity,release,namespace_guard,projection_context=None):
        self.projection_context=projection_context;self.root=safe_path(trusted_source_root);self.root_identity=expected_root_identity;self.source_identity=expected_source_identity;self.release=release;self.guard=namespace_guard
        if release not in ('2026.10.5','2026.10.9') or not callable(namespace_guard):raise SafeError('capability-unaccepted')
        from .capture_backends import _platform_contract
        self.platform_contract={**_platform_contract(),'provider':PROVIDER_ID,'sqlite':sqlite3.sqlite_version,'sqlite_build':_sqlite_build(),'journal':'DELETE-only','page_work':'bounded-same-pinned-connection-online-backup'}
        self.platform_contract_digest=digest(self.platform_contract)
        self.code_sha256=_metadata(Path(__file__).resolve(),8*1024*1024)['sha256']
        self.environment_digest=digest({'provider':PROVIDER_ID,'root':str(self.root),'root_identity':expected_root_identity,'source_identity':expected_source_identity,'release':release,'python':_metadata(Path(__import__('sys').executable).resolve(),128*1024*1024),'sqlite':sqlite3.sqlite_version,'sqlite_build':_sqlite_build(),'namespace_contract':'operator-protected-no-rename-v1','journal':'delete-only','memory':'sampled-RSS-watchdog-v1'})
    def capture_database(self,requirement,context):
        cap=context.capability(self.provider_id)
        if (cap['backend_code_sha256'],cap['environment_digest'],cap['release'],cap['platform_contract_digest'])!=(self.code_sha256,self.environment_digest,self.release,self.platform_contract_digest):raise SafeError('capability-unaccepted')
        if not {'quarantine-capture','quarantine-verify','quarantine-restore'}<=set(cap['allowed_actions']):raise SafeError('capability-unaccepted')
        db=context.database(requirement['database_id']);source=context.source_path(db['key'])
        if db['database_type']!='quarantine-schema2' or db['schema_contract_digest']!=SCHEMA_CONTRACT or source!=self.root/'openclaw-quarantine.sqlite':raise SafeError('binding-mismatch')
        context.check_source(db);artifact=context.output_root/(db['database_id']+'-raw.sqlite')
        raw=capture(source,artifact,trusted_source_root=self.root,expected_root_identity=self.root_identity,expected_source_identity=self.source_identity,release=self.release,budgets=context.remaining_budgets(),namespace_guard=self.guard)
        context.write('receipts/'+db['database_id']+'-create.json',raw)
        return {'database':db,'artifact':context.file(artifact),'provider_manifest':None,'raw':raw}
    def verify_database(self,captured,context):
        artifact=context.output_root/captured['artifact']['path'];raw=captured['raw'];context.check_file(captured['artifact']);verified=verify(artifact,raw,budgets=context.remaining_budgets())
        restored=context.output_root/(captured['database']['database_id']+'-raw-readback.sqlite')
        result=restore_raw(artifact,restored,raw,budgets=context.remaining_budgets())
        if result['readback']!=verified['readback']:raise SafeError('verification-failed')
        context.check_file(captured['artifact']);context.tick()
        return {'readback':verified['readback'],'source_transaction_digest':raw['source_transaction_digest'],'receipts':[]}

def _sqlite_build():
    with closing(sqlite3.connect(':memory:')) as db:return [r[0] for r in db.execute('PRAGMA compile_options')]

def verify_projection_data(projection,*,verification,raw_generation_sha256,raw_artifact,expected_transform_code_sha256,expected_transform_policy_digest,_deadline=None):
    """Data joins only. S05 owns execution of the narrow target transform."""
    from .layers import validate
    validate('Projection',projection,_deadline=_deadline,_capture=True);validate('ProjectionVerify',verification,_deadline=_deadline,_capture=True)
    empty=bytes_digest(b'',_deadline=_deadline)
    if (projection['raw_generation_sha256'],projection['raw_artifact'],projection['transform_code_sha256'],projection['transform_policy_digest'])!=(raw_generation_sha256,raw_artifact,expected_transform_code_sha256,expected_transform_policy_digest):raise SafeError('binding-mismatch')
    if projection['raw_artifact']['path']==projection['projection_artifact']['path'] or projection['raw_artifact']['sha256']==projection['projection_artifact']['sha256']:raise SafeError('binding-mismatch')
    if projection['decision_rows_before_digest']!=projection['decision_rows_after_digest'] or projection['cache_rows_after']!=0 or projection['cache_after_digest']!=empty:raise SafeError('verification-failed')
    exact=canonical(verification,_deadline=_deadline)+b'\n';descriptor=projection['independent_verification']
    if (descriptor['bytes'],descriptor['sha256'])!=(len(exact),bytes_digest(exact,_deadline=_deadline)):raise SafeError('verification-failed')
    for key in iter_deadline(('binding','raw_artifact','projection_artifact','transform_id','transform_code_sha256','transform_policy_digest','decision_schema_digest','decision_rows_before_digest','decision_rows_after_digest','cache_rows_after','target_identity_digest','formal_roots_digest','physical_database_identity_digest'),_deadline):
        if projection[key]!=verification[key]:raise SafeError('binding-mismatch')
    if projection['target_identity_digest']!=projection['binding']['target_identity_digest']:raise SafeError('binding-mismatch')
    _deadline_check(_deadline)
    return {'projection_content_join_valid':True,'operational_ready':False,'activation_allowed':False,'writers_started':[]}

def evaluate_target_readiness_data(projection,*,trusted_projection_sha256,proof,trusted_target_proof_sha256,expected_target_identity_digest,expected_formal_roots_digest,expected_physical_database_identity_digest,expected_producer_id,binding,policy,_deadline=None):
    """Validate independently trusted DATA only; no target inspection/activation.

    The caller must already verify projection content/files with S05. Raw state
    cannot satisfy this schema. Source cache is never an input to target proof.
    """
    from .capture import _fresh
    from .layers import validate
    validate('Projection',projection,_deadline=_deadline,_capture=True);validate('TargetProof',proof,_deadline=_deadline,_capture=True);validate('Policy',policy,_deadline=_deadline,_capture=True)
    if bytes_digest(canonical(projection,_deadline=_deadline)+b'\n',_deadline=_deadline)!=trusted_projection_sha256 or bytes_digest(canonical(proof,_deadline=_deadline)+b'\n',_deadline=_deadline)!=trusted_target_proof_sha256:raise SafeError('binding-mismatch')
    if projection['binding']!=binding or proof['binding']!=binding or policy['binding']!=binding:raise SafeError('binding-mismatch')
    if projection['decision_rows_before_digest']!=projection['decision_rows_after_digest'] or projection['cache_after_digest']!=bytes_digest(b'',_deadline=_deadline) or projection['unresolved_decision_count']!=0:raise SafeError('target-proof-required')
    if proof['projection_receipt_sha256']!=trusted_projection_sha256 or proof['projection_artifact_sha256']!=projection['projection_artifact']['sha256'] or proof['producer_id']!=expected_producer_id:raise SafeError('target-proof-required')
    for key,expected in iter_deadline([('target_identity_digest',expected_target_identity_digest),('formal_roots_digest',expected_formal_roots_digest),('physical_database_identity_digest',expected_physical_database_identity_digest)],_deadline):
        if projection[key]!=expected or proof[key]!=expected:raise SafeError('target-proof-required')
    if expected_target_identity_digest!=binding['target_identity_digest'] or expected_target_identity_digest==binding['source_identity_digest']:raise SafeError('target-proof-required')
    _fresh(proof['checked'],proof['expires_at'],policy)
    _deadline_check(_deadline)
    return {'target_proof_join_valid':True,'operational_ready':False,'execution_deferred_to':'S05','activation_allowed':False,'writers_started':[]}

def _projection_worker(source,target,b,result):
    """Fixed Online Backup plus sole admitted cache deletion, isolated process."""
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_FSIZE,(b['max_artifact_bytes'],b['max_artifact_bytes']))
        resource.setrlimit(resource.RLIMIT_CPU,(b['deadline_seconds']+1,b['deadline_seconds']+1))
        before=_engine(source,target,b)['readback'];target=safe_path(target);identity=_identity(target);deadline=time.monotonic()+b['deadline_seconds']
        with closing(sqlite3.connect(target.as_uri()+'?mode=rw&cache=private',uri=True,timeout=b['busy_timeout_ms']/1000)) as conn:
            _disable_extensions(conn);conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,b['max_row_bytes']);conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED,0);conn.set_progress_handler(lambda:1 if time.monotonic()>deadline else 0,1000)
            conn.execute('BEGIN IMMEDIATE')
            try:
                conn.execute('DELETE FROM agent_integrity_verifications');conn.commit()
            except BaseException:conn.rollback();raise
        if _identity(target)!=identity:raise SafeError('source-drift')
        exclusive_json(result,{'ok':True,'before':before})
    except BaseException as exc:
        code=str(exc) if type(exc) is SafeError and str(exc) in ('invalid-schema','budget-exceeded','verification-failed','source-drift','path-unsafe','backend-refused') else 'backend-refused'
        try:exclusive_json(result,{'ok':False,'code':code})
        except BaseException:pass

def project_cache(source,destination,*,budgets,namespace_guard):
    """Derive a fresh nonlive projection; raw source stays byte-for-byte intact.

    Raw and projected all-column typed rows are independently read in separate
    fixed workers. No row-referenced database is ever opened.
    """
    import sys,json
    from .capture_backends import run_bounded
    b=_budgets(budgets);deadline=time.monotonic()+b['deadline_seconds']
    def remaining():
        seconds=int(deadline-time.monotonic())
        if seconds<1:raise SafeError('budget-exceeded')
        return dict(b,deadline_seconds=min(seconds,b['deadline_seconds']))
    source=_source(safe_path(source),b);destination=safe_path(destination)
    if overlaps(source,destination) or not callable(namespace_guard):raise SafeError('path-unsafe')
    before=_metadata(source,b['max_artifact_bytes'],deadline=deadline);sourceidentity=_identity(source);namespace_guard(source.parent,None,'before-projection')
    raw=describe(source,budgets=remaining())['readback'];remaining();stage=_stage(destination,b);identity=_identity(stage)
    try:
        result=stage/'worker.json';projected=stage/'database.sqlite';program=("import sys,json;sys.path.insert(0,sys.argv[1]);from trasporto.quarantine import _projection_worker;_projection_worker(sys.argv[2],sys.argv[3],json.loads(sys.argv[4]),sys.argv[5])")
        allocated=remaining()
        argv=[str(Path(sys.executable).resolve()),'-I','-B','-c',program,str(Path(__file__).resolve().parent.parent),str(source),str(projected),json.dumps(allocated,separators=(',',':')),str(result)]
        run_bounded(argv,stage/'worker-output',environment=_worker_environment(stage),cwd=stage,budgets=allocated,scratch_root=stage)
        value=read_json(result,max_bytes=b['max_command_bytes'])
        if type(value) is not dict or value.get('ok') is not True:raise SafeError('verification-failed')
        fields(value,('ok','before'))
        if value['before']!=raw:raise SafeError('verification-failed')
        after=describe(projected,budgets=remaining())['readback'];remaining();a={r['name']:r for r in raw['tables']};z={r['name']:r for r in after['tables']}
        if raw['schema_digest']!=after['schema_digest'] or a['quarantined_databases']!=z['quarantined_databases'] or z['agent_integrity_verifications']['rows']!=0 or z['agent_integrity_verifications']['typed_rows_digest']!=hashlib.sha256(b'').hexdigest():raise SafeError('verification-failed')
        if _identity(source)!=sourceidentity or _metadata(source,b['max_artifact_bytes'],deadline=deadline)!=before:raise SafeError('source-drift')
        namespace_guard(source.parent,None,'before-projection-publication');remaining();_publish(projected,destination)
        return {'before':raw,'after':after,'artifact':_metadata(destination,b['max_artifact_bytes'],deadline=deadline),'physical_database_identity_digest':_identity(destination),'operational_ready':False,'activation_allowed':False,'writers_started':[]}
    finally:_cleanup(stage,identity)
