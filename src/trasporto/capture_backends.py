"""Operator-pinned official offline backend and audit-only semantic derivation."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import sqlite3
import stat
import subprocess
import time
from .integrity import SafeError,canonical,digest,_deadline_check,iter_deadline,fields,safe_path,relative,contains,overlaps,read_json,exclusive_json
from .transport import _metadata,_regular,_stop_owned_process,_RetainedChild,_retention_capability
from .openclaw import capture_command_plan
from .quarantine import _directory_sync,_disable_extensions

PROVIDER_ID='official-openclaw-v1'

def _platform_contract():
    import platform
    if platform.system() not in ('Darwin','Linux'):raise SafeError('capability-unaccepted')
    return {'schema':'trasporto-posix-capture-platform-v1','system':platform.system(),
            'memory_enforcement':'sampled-rss-watchdog','watchdog_poll_ms':100,
            'inspection_timeout_seconds':1,'scratch_enforcement':'sampled-owned-tree',
            'file_byte_enforcement':'kernel-RLIMIT_FSIZE','cpu_enforcement':'kernel-RLIMIT_CPU',
            'total_deadline':'owned-process-group-watchdog','python_worker':'fixed-isolated-I-B-minimal-env',
            'namespace':'operator-protected-no-hostile-same-uid','durability':'file-and-directory-fsync-or-refuse'}


def _scratch_size(root,b,*,deadline=None):
    _deadline_check(deadline)
    total=count=0
    def walk(path,depth):
        nonlocal total,count
        _deadline_check(deadline)
        if depth>b['max_depth']:raise SafeError('budget-exceeded')
        with os.scandir(path) as entries:
            for entry in iter_deadline(entries,deadline):
                count+=1
                if count>b['max_entries']:raise SafeError('budget-exceeded')
                try:s=entry.stat(follow_symlinks=False)
                except FileNotFoundError:continue # owned child removed between watchdog samples
                _deadline_check(deadline)
                if stat.S_ISDIR(s.st_mode):
                    try:walk(Path(entry.path),depth+1)
                    except FileNotFoundError:continue
                elif stat.S_ISREG(s.st_mode):total+=s.st_size
                else:raise SafeError('path-unsafe')
                if total>b['max_scratch_bytes']:raise SafeError('budget-exceeded')
    walk(root,0);return total

def inspect_process_budget(pid,budgets,scratch_root,*,deadline=None):
    """Shared sampled RSS/owned-scratch watchdog, not a kernel RSS ceiling."""
    _scratch_size(scratch_root,budgets,deadline=deadline)
    _deadline_check(deadline)
    remaining=1 if deadline is None else deadline-time.monotonic()
    if remaining<=0:raise SafeError('budget-exceeded')
    ps=subprocess.run(['/bin/ps','-g',str(pid),'-o','pgid=,rss='],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=min(1,remaining),env={'PATH':os.defpath})
    _deadline_check(deadline)
    if ps.returncode or not ps.stdout.strip() or len(ps.stdout)>8*1024*1024:raise SafeError('backend-refused')
    rss=0
    for line in iter_deadline(ps.stdout.splitlines(),deadline):
        pair=line.split()
        if len(pair)!=2:raise SafeError('backend-refused')
        if int(pair[0])==pid:rss+=int(pair[1])*1024
    if rss>budgets['max_memory_bytes']:raise SafeError('budget-exceeded')
    return rss

def run_bounded(argv,output,*,environment,cwd,budgets,scratch_root,child_umask=0o077,owned_ledger=None,deadline=None,_s06_channel=None):
    """Fixed argv, process-group deadline/output/scratch and sampled RSS bounds.

    RSS and scratch are sampled at <=100ms plus the bounded inspection cost;
    this is not a promise of zero transient overshoot or a kernel RSS ceiling.
    """
    from .capture import validate
    absolute=deadline
    if absolute is not None:
        import math
        if type(absolute) not in (int,float) or not math.isfinite(absolute):raise SafeError('invalid-schema')
        _deadline_check(absolute);started=time.monotonic()
        from .relocation import _node
        from .layers import _resolve
        from . import capture
        _node(_resolve(capture._DEFS['Budget'],domain='capture',deadline=absolute),budgets,deadline=absolute);_deadline_check(absolute)
    else:validate('Budget',budgets)
    if child_umask not in (0,0o077):raise SafeError('backend-refused')
    _retention_capability()
    b=budgets;deadline=time.monotonic()+b['deadline_seconds'] if absolute is None else min(absolute,started+b['deadline_seconds']);_deadline_check(deadline);process=None;ownership=None;selector=selectors.DefaultSelector()
    try:
        _deadline_check(deadline);fd=os.open(safe_path(output,_deadline=deadline),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        if owned_ledger is not None:
            try:owned_ledger.register(Path(output))
            except BaseException:os.close(fd);raise
        with os.fdopen(fd,'wb') as stream:
            def limits():
                resource.setrlimit(resource.RLIMIT_FSIZE,(b['max_artifact_bytes'],b['max_artifact_bytes']))
                resource.setrlimit(resource.RLIMIT_CPU,(b['deadline_seconds']+1,b['deadline_seconds']+1))
            stdin=stderr=subprocess.DEVNULL
            if _s06_channel is not None:
                from .s06_validation import _TickChannel
                if type(_s06_channel) is not _TickChannel:raise SafeError('capability-unaccepted')
                stdin,stderr=_s06_channel.streams()
            _deadline_check(deadline);process=subprocess.Popen([str(x) for x in argv],stdin=stdin,stdout=subprocess.PIPE,stderr=stderr,env=environment,cwd=cwd,start_new_session=True,umask=child_umask,preexec_fn=limits)
            ownership=_RetainedChild(process)
            if _s06_channel is not None:_s06_channel.started()
            selector.register(process.stdout,selectors.EVENT_READ);total=0
            while selector.get_map() or ownership.status() is None:
                if time.monotonic()>deadline:raise SafeError('budget-exceeded')
                if absolute is None:inspect_process_budget(process.pid,b,scratch_root)
                else:inspect_process_budget(process.pid,b,scratch_root,deadline=deadline)
                _deadline_check(deadline)
                for key,_ in selector.select(min(0.1,max(0,deadline-time.monotonic()))):
                    _deadline_check(deadline);chunk=os.read(key.fd,min(65536,b['max_command_bytes']-total+1))
                    if not chunk:selector.unregister(key.fileobj);continue
                    _deadline_check(deadline);total+=len(chunk)
                    if total>b['max_command_bytes']:raise SafeError('budget-exceeded')
                    stream.write(chunk);_deadline_check(deadline)
            if ownership.status()!=0:raise SafeError('backend-refused')
            _deadline_check(deadline);stream.flush();_deadline_check(deadline);os.fsync(stream.fileno());_deadline_check(deadline)
        _scratch_size(scratch_root,b,deadline=deadline if absolute is not None else None);_deadline_check(deadline)
    except SafeError:raise
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        _deadline_check(deadline)
        try:exclusive_json(Path(output).with_suffix('.failure.json'),{'exception_class':type(exc).__name__,'errno':getattr(exc,'errno',None)},_deadline=deadline if absolute is not None else None)
        except OSError:pass
        raise SafeError('backend-refused') from None
    finally:
        selector.close()
        if process is not None:
            _stop_owned_process(process,ownership=ownership)


def _official_manifest(raw,db):
    fields(raw,('schemaVersion','snapshotId','createdAt','database','artifact'))
    fields(raw['database'],('role','basename','userVersion'),('agentId',));fields(raw['artifact'],('path','sha256','sizeBytes'))
    role=db['database_type'];expected={'role':role,'basename':'openclaw.sqlite' if role=='global' else 'openclaw-agent.sqlite','userVersion':20 if role=='global' else 25}
    if role=='agent':expected['agentId']=db['agent_id']
    if type(raw['schemaVersion']) is not int or raw['schemaVersion']!=1 or raw['database']!=expected or type(raw['database']['userVersion']) is not int:raise SafeError('verification-failed')
    if raw['artifact']['path']!='database.sqlite' or type(raw['artifact']['sizeBytes']) is not int or raw['artifact']['sizeBytes']<1 or type(raw['artifact']['sha256']) is not str or not re.fullmatch('[a-f0-9]{64}',raw['artifact']['sha256']):raise SafeError('verification-failed')
    if not isinstance(raw['snapshotId'],str) or not re.fullmatch('[A-Za-z0-9_.-]{1,128}',raw['snapshotId']) or not isinstance(raw['createdAt'],str) or len(raw['createdAt'])>64:raise SafeError('verification-failed')
    return raw


def _readback(path,db,b):
    """Trusted fixed probe: full schema and every typed row, no manifest SQL."""
    start=time.monotonic();deadline=start+b['deadline_seconds'];path=safe_path(path)
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro&cache=private',uri=True,timeout=b['busy_timeout_ms']/1000)) as con:
        con.execute('PRAGMA query_only=ON');_disable_extensions(con);con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,b['max_row_bytes']);con.set_progress_handler(lambda: int(time.monotonic()>deadline),1000);con.execute('BEGIN')
        version=20 if db['database_type']=='global' else 25
        if con.execute('PRAGMA user_version').fetchone()[0]!=version:raise SafeError('verification-failed')
        owner=con.execute('SELECT role,schema_version,agent_id FROM schema_meta').fetchall()
        if owner!=[(db['database_type'],version,db['agent_id'])]:raise SafeError('verification-failed')
        if con.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or con.execute('PRAGMA foreign_key_check').fetchall():raise SafeError('verification-failed')
        schema=con.execute('SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name').fetchall()
        if len(schema)>b['max_entries']:raise SafeError('budget-exceeded')
        tables=[];total_rows=total_bytes=0
        for (name,) in con.execute("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name"):
            if len(name)>256:raise SafeError('invalid-schema')
            # Name comes from a verified DB, never a receipt; quoting cannot
            # introduce another statement. Sort typed encodings independent of
            # SQL row order using a bounded collection.
            encoded=[]
            for row in con.execute('SELECT * FROM "'+name.replace('"','""')+'"'):
                total_rows+=1
                if total_rows>b['max_rows'] or time.monotonic()>deadline:raise SafeError('budget-exceeded')
                tagged=[]
                for v in row:
                    if v is None:tagged.append(['null',None])
                    elif type(v) is int:tagged.append(['integer',str(v)])
                    elif type(v) is float:tagged.append(['real',v.hex()])
                    elif type(v) is str:tagged.append(['text',v.encode('utf-8').hex()])
                    elif type(v) is bytes:tagged.append(['blob',v.hex()])
                    else:raise SafeError('invalid-schema')
                value=canonical(tagged);total_bytes+=len(value)
                if len(value)>b['max_row_bytes'] or total_bytes>b['max_source_bytes'] or total_bytes>b['max_memory_bytes']//4:raise SafeError('budget-exceeded')
                encoded.append(value)
            h=hashlib.sha256()
            for value in sorted(encoded):h.update(value+b'\n')
            tables.append({'name':name,'rows':len(encoded),'typed_rows_digest':h.hexdigest()})
        con.rollback()
    return {'scope':'official-owner-schema-and-declared-probes','schema_digest':digest(schema),'tables':tables,'checks':{k:True for k in ('integrity_ok','foreign_keys_empty','schema_ok','owner_binding_ok','content_readback_ok')}}


class OfficialCaptureBackend:
    provider_id=PROVIDER_ID
    def __init__(self,*,runtime,launcher,runtime_sha256,launcher_sha256,release,profile_name,source_state,config_path):
        from .integrity import identifier
        self.runtime=safe_path(runtime);self.launcher=safe_path(launcher);self.runtime_hash=runtime_sha256;self.launcher_hash=launcher_sha256
        identifier(profile_name);self.profile=profile_name;self.state=safe_path(source_state);self.config=safe_path(config_path)
        if release not in ('2026.10.5','2026.10.9') or not contains(self.state,self.config,strict=True):raise SafeError('capability-unaccepted')
        self.release=release;self.check_identity()
        self.platform_contract=_platform_contract();self.platform_contract_digest=digest(self.platform_contract)
        self.code_sha256=_metadata(Path(__file__).resolve(),MAX_CODE)['sha256']
        self.environment_digest=digest({'runtime':self.runtime_hash,'launcher':self.launcher_hash,'profile':profile_name,'state':str(self.state),'config':str(self.config),'environment_contract':'minimal-v1'})
    def check_identity(self):
        if _metadata(self.runtime,512*1024*1024)['sha256']!=self.runtime_hash or _metadata(self.launcher,MAX_CODE)['sha256']!=self.launcher_hash:raise SafeError('capability-unaccepted')
    def environment(self,root):
        root=safe_path(root)
        return {'HOME':str(root/'home'),'OPENCLAW_HOME':str(root/'home'),'OPENCLAW_STATE_DIR':str(self.state),'OPENCLAW_CONFIG_PATH':str(self.config),'XDG_CONFIG_HOME':str(root/'home'/'config'),'XDG_STATE_HOME':str(root/'home'/'state'),'XDG_CACHE_HOME':str(root/'home'/'cache'),'TMPDIR':str(root/'tmp'),'PATH':str(self.runtime.parent)+os.pathsep+os.defpath,'LANG':'C.UTF-8','TZ':'UTC'}
    def check_capability(self,cap):
        from .capture import validate
        validate('Capability',cap)
        if (cap['provider_id'],cap['release'],cap['backend_code_sha256'],cap['environment_digest'],cap['platform_contract_digest'])!=(self.provider_id,self.release,self.code_sha256,self.environment_digest,self.platform_contract_digest):raise SafeError('capability-unaccepted')
    def _call(self,action,context,label,*,restore_environment=None,**kwargs):
        self.check_identity();context.tick();cap=context.capability(self.provider_id)
        if restore_environment is None:self.check_capability(cap)
        else:self.check_restore_capability(cap,context)
        if action not in cap['allowed_actions']:raise SafeError('capability-unaccepted')
        env=self.environment(context.output_root)
        if restore_environment is not None:
            if action!='sqlite-restore' or restore_environment!=context.fixed_restore_environment(self.runtime):raise SafeError('capability-unaccepted')
            env=restore_environment
        plan=capture_command_plan(action,runtime=self.runtime,launcher=self.launcher,profile_name=self.profile,environment=env,protected_roots=context.protected_roots,**kwargs)
        output=context.output_root/'receipts'/(label+'.json')
        run_bounded(plan['argv'],output,environment=env,cwd=context.output_root,budgets=context.remaining_budgets(),scratch_root=context.output_root,child_umask=0 if action=='archive-audit-restore' else 0o077,owned_ledger=getattr(context,'tree',None))
        self.check_identity();context.tick();value=read_json(output,max_bytes=context.budgets['max_command_bytes'])
        if type(value) is not dict or (value.get('verified') is not True if action=='archive-create' else value.get('ok') is not True):raise SafeError('backend-refused')
        return value,context.file(output)
    def capture_database(self,requirement,context):
        db=context.database(requirement['database_id']);source=context.source_path(db['key']);expected=self.state/('state/openclaw.sqlite' if db['database_type']=='global' else 'agents/'+str(db['agent_id'])+'/agent/openclaw-agent.sqlite')
        if source!=expected or db['database_type'] not in ('global','agent'):raise SafeError('binding-mismatch')
        context.check_source(db)
        repository=context.output_root/('native-'+db['database_id'])
        action='sqlite-create-'+db['database_type'];kwargs={'repository':repository}
        if db['database_type']=='agent':kwargs['agent_id']=db['agent_id']
        created,receipt=self._call(action,context,db['database_id']+'-create',**kwargs)
        fields(created,('ok','snapshotPath','manifest'));manifest=_official_manifest(created['manifest'],db);snapshot=safe_path(created['snapshotPath'])
        if snapshot!=repository/manifest['snapshotId'] or not contains(repository,snapshot,strict=True):raise SafeError('path-unsafe')
        original=snapshot/'manifest.json'
        if read_json(original,max_bytes=context.budgets['max_command_bytes'])!=manifest:raise SafeError('verification-failed')
        artifact=snapshot/'database.sqlite';metadata=_metadata(artifact,context.budgets['max_artifact_bytes'])
        if metadata!={'bytes':manifest['artifact']['sizeBytes'],'sha256':manifest['artifact']['sha256']}:raise SafeError('verification-failed')
        context.sync_tree(snapshot);context.sync_tree(repository)
        context.check_source(db)
        return {'database':db,'snapshot':snapshot,'artifact':context.file(artifact),'provider_manifest':context.file(original),'create_receipt':receipt,'manifest':manifest}
    def verify_database(self,capture,context):
        db=capture['database'];artifact=capture['artifact'];manifest=capture['manifest'];context.check_file(artifact);context.check_file(capture['provider_manifest'])
        scratch=context.directory('verify-'+db['database_id'])
        verified,receipt=self._call('sqlite-verify',context,db['database_id']+'-verify',artifact=capture['snapshot'],scratch=scratch)
        if verified.get('manifest')!=manifest or verified.get('snapshotPath')!=str(capture['snapshot']):raise SafeError('verification-failed')
        before=readback_database(context.output_root/artifact['path'],db,budgets=context.remaining_budgets(),scratch_root=context.output_root)
        restored=context.output_root/(db['database_id']+'-readback.sqlite')
        result,restorereceipt=self._call('sqlite-restore',context,db['database_id']+'-restore',artifact=capture['snapshot'],target=restored)
        if result.get('manifest')!=manifest or result.get('targetPath')!=str(restored):raise SafeError('verification-failed')
        after=readback_database(restored,db,budgets=context.remaining_budgets(),scratch_root=context.output_root)
        if before!=after:raise SafeError('verification-failed')
        context.check_file(artifact);context.check_file(capture['provider_manifest']);context.tick()
        return {'readback':before,'source_transaction_digest':None,'receipts':[receipt,restorereceipt]}
    def check_restore_capability(self,cap,context):
        """Source proof and target tool identity are distinct digest domains.

        Accepted older source backend code/environment is not silently relabeled
        as the new restorer. The target uses pinned new code plus an actual exact
        native-version probe in private owned state, never a source/live HOME.
        """
        from .capture import validate
        validate('Capability',cap);self.check_identity()
        if cap['status']!='integration-passed' or cap['provider_id']!=self.provider_id or cap['release']!=self.release or cap['capability_receipt']['sha256'] not in context.policy['accepted_capability_digests'] or 'sqlite-restore' not in cap['allowed_actions']:raise SafeError('capability-unaccepted')
        if self.release=='2026.10.9' and (cap['package_compatibility_receipt'] is None or cap['package_compatibility_receipt']['sha256'] not in context.policy['accepted_compatibility_digests']):raise SafeError('capability-unaccepted')
        if _metadata(Path(__file__).resolve(),MAX_CODE)['sha256']!=self.code_sha256:raise SafeError('capability-unaccepted')
        if self.provider_id not in context.target_tool_proofs:
            env=context.fixed_restore_environment(self.runtime);output=context.output_root/'receipts/official-restore-version.txt'
            run_bounded([str(self.runtime),str(self.launcher),'--version'],output,environment=env,cwd=context.output_root,budgets=context.remaining_budgets(),scratch_root=context.output_root,owned_ledger=context.tree)
            descriptor=context.file(output);value=output.read_text('utf-8').strip()
            if re.fullmatch(r'OpenClaw '+re.escape(self.release)+r' \([a-f0-9]{7,40}\)',value) is None:raise SafeError('capability-unaccepted')
            context.target_tool_proofs[self.provider_id]={'release':self.release,'runtime_sha256':self.runtime_hash,'launcher_sha256':self.launcher_hash,'backend_code_sha256':self.code_sha256,'environment_digest':digest(env),'version_output':descriptor}
        return context.target_tool_proofs[self.provider_id]
    def restore_database(self,entry,destination,context):
        """Fixed official native snapshot restore, followed by all-row readback.

        The original full archive is never restored into the runtime tree.
        """
        db=context.database(entry['database_id'])
        if db['database_type'] not in ('global','agent') or entry['provider_manifest'] is None:raise SafeError('unknown-database')
        artifact=context.payload_root/entry['artifact']['path'];manifestpath=context.payload_root/entry['provider_manifest']['path']
        manifest=_official_manifest(read_json(manifestpath),db)
        if _metadata(artifact,context.budgets['max_artifact_bytes'],deadline=context.deadline)!={k:entry['artifact'][k] for k in ('bytes','sha256')}:raise SafeError('verification-failed')
        if artifact!=manifestpath.parent/manifest['artifact']['path']:raise SafeError('binding-mismatch')
        before=readback_database(artifact,db,budgets=context.remaining_budgets(),scratch_root=context.output_root)
        value,receipt=self._call('sqlite-restore',context,db['database_id']+'-target-restore',restore_environment=context.fixed_restore_environment(self.runtime),artifact=manifestpath.parent,target=destination)
        if value.get('manifest')!=manifest or value.get('targetPath')!=str(destination):raise SafeError('verification-failed')
        after=readback_database(destination,db,budgets=context.remaining_budgets(),scratch_root=context.output_root)
        if before!=after or after!=context.native_verification(db['database_id'])['readback']:raise SafeError('verification-failed')
        return {'readback':after,'receipt':receipt}
    def create_archive(self,context):
        path=context.output_root/'official-archive.tar.gz';created,receipt=self._call('archive-create',context,'archive-create',artifact=path)
        if created.get('verified') is not True or created.get('onlyConfig') is not False or created.get('includeWorkspace') is not True or created.get('archivePath')!=str(path):raise SafeError('verification-failed')
        return {'artifact':context.file(path),'create_receipt':receipt,'created':created}
    def verify_archive(self,archive,context):
        context.check_file(archive['artifact']);value,receipt=self._call('archive-verify',context,'archive-verify',artifact=context.output_root/archive['artifact']['path'])
        if value.get('runtimeVersion')!=self.release:raise SafeError('verification-failed')
        context.check_file(archive['artifact']);return receipt
    def restore_archive_audit(self,archive,context):
        context.check_file(archive['artifact']);value,receipt=self._call('archive-audit-restore',context,'archive-restore',artifact=context.output_root/archive['artifact']['path'],target=context.audit_root)
        if value.get('runtimeVersion')!=self.release:raise SafeError('verification-failed')
        info=context.audit_root.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o700 or info.st_uid!=os.getuid():raise SafeError('path-unsafe')
        context.check_file(archive['artifact']);return receipt

MAX_CODE=8*1024*1024

def derive_non_db(manifest,context,*,native_generation_sha256,archive_sha256):
    """Derive separate payloads from official full audit restore, never parse tar.

    Directory entries are explicit source-inventory scaffolds. We do not claim
    extractor-created parents were original archive members. Every regular leaf
    has an exact materialized archive-relative member provenance.
    """
    from .inventory import physical_identity
    from .capture import validate
    fields(manifest,('schemaVersion','runtimeVersion','archiveRoot','assets','sqliteSnapshots','externalSymbolicLinks'),('createdAt','platform','nodeVersion','options','paths','skipped'))
    if type(manifest['schemaVersion']) is not int or manifest['schemaVersion']!=1 or manifest['runtimeVersion']!=context.release or manifest['externalSymbolicLinks']!=[]:raise SafeError('verification-failed')
    archive_root=relative(manifest['archiveRoot'])
    if len(archive_root.parts)!=1 or type(manifest['assets']) is not list or not 1<=len(manifest['assets'])<=64:raise SafeError('invalid-schema')
    roots={r['id']:r for r in context.inventory['roots']};source={(e['key']['root_id'],e['key']['path']):e for e in context.inventory['entries']};dbs={d['database_id']:d for d in context.inventory['databases']};mapping=[]
    for asset in manifest['assets']:
        fields(asset,('kind','sourcePath','archivePath'))
        if asset['kind'] not in ('state','workspace','agent','config','oauth'):raise SafeError('invalid-schema')
        original=safe_path(asset['sourcePath']);member=relative(asset['archivePath']);base=safe_path(context.audit_root/member)
        matches=[(rid,safe_path(r['source_path'])) for rid,r in roots.items() if contains(r['source_path'],original)]
        if len(matches)!=1 or member.parts[0]!=archive_root.parts[0] or not contains(context.audit_root,base,strict=True):raise SafeError('path-unsafe')
        rid,root=matches[0]
        if any(overlaps(base,old[0]) or overlaps(original,old[1]) for old in mapping):raise SafeError('coverage-conflict')
        mapping.append((base,original,rid,root))
    expected_official={str(safe_path(roots[d['key']['root_id']]['source_path'])/d['key']['path']):(d['database_type'],d['agent_id']) for d in dbs.values() if d['database_type'] in ('global','agent')}
    observed={}
    for item in manifest['sqliteSnapshots']:
        fields(item,('sourcePath','role'),('agentId',))
        path=str(safe_path(item['sourcePath']))
        if path in observed:raise SafeError('coverage-conflict')
        observed[path]=(item['role'],item.get('agentId'))
    if observed!=expected_official:raise SafeError('coverage-conflict')
    found={};rows=[];all_files=[];aliases=set();total=0;count=0
    def walk(path,depth):
        nonlocal count,total
        context.tick();count+=1
        if count>context.budgets['max_entries'] or depth>context.budgets['max_depth']:raise SafeError('budget-exceeded')
        s=path.lstat()
        if stat.S_ISLNK(s.st_mode) or s.st_dev!=context.audit_root.stat().st_dev:raise SafeError('path-unsafe')
        if stat.S_ISDIR(s.st_mode):
            with os.scandir(path) as children:names=sorted(e.name for e in children)
            for name in names:walk(path/name,depth+1)
            return
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:raise SafeError('path-unsafe')
        total+=s.st_size
        if total>context.budgets['max_scratch_bytes']:raise SafeError('budget-exceeded')
        if path==context.audit_root/archive_root/'manifest.json':return
        matches=[m for m in mapping if contains(m[0],path)]
        if len(matches)!=1:raise SafeError('coverage-conflict')
        base,original,rid,root=matches[0];sourcepath=original/path.relative_to(base);rel=sourcepath.relative_to(root).as_posix();key=(rid,rel)
        import unicodedata
        alias=(rid,unicodedata.normalize('NFC',rel).casefold())
        if alias in aliases:raise SafeError('path-unsafe')
        aliases.add(alias)
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:header=stream.read(16)
        like=header==b'SQLite format 3\x00' or rel.endswith(('.sqlite','.sqlite3','.db'))
        e=source.get(key);dbid=e['database_id'] if e else None
        if like and (dbid is None or dbid not in dbs):raise SafeError('unknown-database')
        if e is None:
            # Known DB sidecars remain audit-only; no unexplained arbitrary file.
            parent=next((k for k in source if k[0]==rid and any(rel==k[1]+suf for suf in ('-wal','-shm','-journal')) and source[k]['database_id'] is not None),None)
            if parent is None:raise SafeError('coverage-conflict')
            rows.append({'key':{'root_id':rid,'path':rel},'source_archive_member':path.relative_to(context.audit_root).as_posix(),'classification':'audit-only-db-sidecar'});return
        if key in found:raise SafeError('coverage-conflict')
        metadata=_metadata(path,context.budgets['max_artifact_bytes']);found[key]=path
        classification='audit-only-native-db' if dbid else 'excluded-policy' if e['disposition']!='non-db-base' or rel.endswith(('-wal','-shm','-journal','.lock')) else 'non-db-semantic'
        rows.append({'key':e['key'],'source_archive_member':path.relative_to(context.audit_root).as_posix(),'classification':classification,**metadata,'mode':stat.S_IMODE(s.st_mode)})
        if classification=='non-db-semantic':
            if (e['kind'],e['bytes'],e['mode'])!=('file',metadata['bytes'],stat.S_IMODE(s.st_mode)):raise SafeError('source-drift')
            expected=digest({'physical':physical_identity(sourcepath),'content':metadata})
            if expected!=e['identity_digest']:raise SafeError('source-drift')
            all_files.append((key,path,metadata))
    walk(context.audit_root,0)
    for key,e in source.items():
        if e['kind']=='symlink':raise SafeError('path-unsafe')
        if e['kind']=='file' and e['disposition'] in ('native-db','non-db-base') and key not in found:raise SafeError('coverage-conflict')
    entries=[];payloads=[]
    if all_files:payloadroot=context.directory('semantic-payloads')
    for number,(key,path,metadata) in enumerate(sorted(all_files)):
        e=source[key];destination=payloadroot/(str(number)+'.payload');before=_metadata(path,context.budgets['max_artifact_bytes'])
        fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as out,os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
            copied=0
            for chunk in iter(lambda:stream.read(65536),b''):
                copied+=len(chunk);context.tick()
                if copied>metadata['bytes']:raise SafeError('source-drift')
                out.write(chunk)
            out.flush();os.fsync(out.fileno())
        if _metadata(path,context.budgets['max_artifact_bytes'])!=before or _metadata(destination,context.budgets['max_artifact_bytes'])!=metadata:raise SafeError('source-drift')
        descriptor=context.file(destination);payloads.append(descriptor)
        entries.append({'key':e['key'],'kind':'file','bytes':metadata['bytes'],'mode':e['mode'],'sha256':metadata['sha256'],'payload_path':descriptor['path'],'link_target':None,'source_archive_member':path.relative_to(context.audit_root).as_posix(),'authority':'archive-derived-non-db','database_id':None,'base_entry_sha256':None,'policy_rule_id':e['policy_rule_id']})
    for key,e in sorted(source.items()):
        if e['kind']=='directory' and e['disposition']=='non-db-base':entries.append({'key':e['key'],'kind':'directory','bytes':0,'mode':e['mode'],'sha256':None,'payload_path':None,'link_target':None,'source_archive_member':None,'authority':'archive-derived-non-db','database_id':None,'base_entry_sha256':None,'policy_rule_id':e['policy_rule_id']})
    entries.sort(key=lambda e:(e['key']['root_id'],e['key']['path']))
    layer={'schema':'trasporto-layer-manifest-v1','binding':context.inventory['binding'],'layer_id':'non-db-semantic','kind':'non-db-semantic','sequence':1,'native_generation_sha256':native_generation_sha256,'official_archive_sha256':archive_sha256,'entry_manifest_digest':digest(entries),'entries':entries,'payloads':payloads,'state':'raw_audit_only'}
    if entries:validate('Layer',layer)
    # Preserve original manifest EXACT bytes, not a rewritten substitute.
    original=context.audit_root/archive_root/'manifest.json';destination=context.output_root/'official-manifest.json';raw=original.read_bytes()
    if len(raw)>context.budgets['max_command_bytes']:raise SafeError('budget-exceeded')
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    official=context.file(destination);materialized=context.write('materialized-inventory.json',{'schema':'trasporto-official-audit-inventory-v1','enumeration_scope':'materialized-leaves-not-original-tar-entry-count','entries':rows})
    return layer if entries else None,official,materialized

def _official_readback_worker(path,database,budgets,result):
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_FSIZE,(budgets['max_command_bytes'],budgets['max_command_bytes']))
        resource.setrlimit(resource.RLIMIT_CPU,(budgets['deadline_seconds']+1,budgets['deadline_seconds']+1))
        exclusive_json(result,{'ok':True,'readback':_readback(path,database,budgets)})
    except BaseException as exc:
        code=str(exc) if type(exc) is SafeError and str(exc) in ('verification-failed','budget-exceeded','invalid-schema') else 'verification-failed'
        try:exclusive_json(result,{'ok':False,'code':code})
        except BaseException:pass

def readback_database(path,database,*,budgets,scratch_root,deadline=None):
    """Fixed official-owner all-row probe in an isolated bounded worker."""
    import sys,json,tempfile
    from .layers import validate
    from .quarantine import _worker_environment,_identity,_source
    started=time.monotonic();_deadline_check(deadline);validate('Database',database,_deadline=deadline,_capture=True);validate('Budget',budgets,_deadline=deadline,_capture=True)
    if database['database_type'] not in ('global','agent'):raise SafeError('unknown-database')
    deadline=started+budgets['deadline_seconds'] if deadline is None else min(deadline,started+budgets['deadline_seconds']);path=_source(safe_path(path,_deadline=deadline),budgets,deadline=deadline);before=_metadata(path,budgets['max_artifact_bytes'],deadline=deadline)
    stage=Path(tempfile.mkdtemp(prefix='.official-readback-',dir=safe_path(scratch_root,_deadline=deadline)));stage.chmod(0o700);identity=_identity(stage)
    try:
        result=stage/'readback.json';program=("import sys,json;sys.path.insert(0,sys.argv[1]);from trasporto.capture_backends import _official_readback_worker;_official_readback_worker(sys.argv[2],json.loads(sys.argv[3]),json.loads(sys.argv[4]),sys.argv[5])")
        seconds=int(deadline-time.monotonic())
        if seconds<1:raise SafeError('budget-exceeded')
        allocated=dict(budgets,deadline_seconds=min(seconds,budgets['deadline_seconds']))
        argv=[str(Path(sys.executable).resolve()),'-I','-B','-c',program,str(Path(__file__).resolve().parent.parent),str(path),canonical(database,_deadline=deadline).decode(),canonical(allocated,_deadline=deadline).decode(),str(result)]
        run_bounded(argv,stage/'worker-output',environment=_worker_environment(stage),cwd=stage,budgets=allocated,scratch_root=stage,deadline=deadline)
        value=read_json(result,max_bytes=budgets['max_command_bytes'],_deadline=deadline)
        if type(value) is not dict or type(value.get('ok')) is not bool:raise SafeError('verification-failed')
        if not value['ok']:
            fields(value,('ok','code'))
            if value['code'] not in ('verification-failed','budget-exceeded','invalid-schema'):raise SafeError('verification-failed')
            raise SafeError(value['code'])
        fields(value,('ok','readback'));validate('Readback',value['readback'],_deadline=deadline,_capture=True)
        if _metadata(path,budgets['max_artifact_bytes'],deadline=deadline)!=before:raise SafeError('source-drift')
        return value['readback']
    finally:
        _deadline_check(deadline)
        if _identity(stage)!=identity:raise SafeError('cleanup-unknown')
        for child in iter_deadline(stage.iterdir(),deadline):
            if child.name not in ('readback.json','worker-output','worker-output.failure.json') or child.is_symlink() or not child.is_file() or child.stat().st_nlink!=1:raise SafeError('cleanup-unknown')
        for child in iter_deadline(stage.iterdir(),deadline):child.unlink()
        _deadline_check(deadline);stage.rmdir();_deadline_check(deadline);_directory_sync(stage.parent,deadline=deadline);_deadline_check(deadline)
