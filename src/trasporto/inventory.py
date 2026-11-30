"""Deterministic inventory; isolated schema2 probes return hashes, never bodies."""
import os
import stat
from pathlib import Path
from .integrity import SafeError,safe_path
from .profiles import validate_profile

def inventory(profile,*,binding=None,policy=None):
    profile=validate_profile(profile)
    if profile["schema"]==2:return _inventory2(profile,binding=binding,policy=policy)
    result=[]
    for resource in sorted(profile['resources'],key=lambda x:x['id']):
        item=dict(resource,entries=[],reason=None)
        if resource['policy']!='include':
            if resource['required'] and resource['policy'] in ('external','exclude'):
                item.update(policy='blocker',reason='required resource is not transported')
            result.append(item);continue
        root=safe_path(profile['source'][resource['root']+'_root'])
        start=root/resource['path']
        issue=None
        try:
            # Check every intermediate component before lstat to avoid traversing a symlink.
            safe_path(start.parent)
            device=root.lstat().st_dev
            def walk(path):
                info=path.lstat()
                rel=path.relative_to(root).as_posix()
                if info.st_dev!=device or path.is_mount(): raise SafeError('mounted resource refused')
                if stat.S_ISLNK(info.st_mode): raise SafeError('symlink resource refused')
                if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                    raise SafeError('unsupported resource type')
                item['entries'].append({'path':rel,'kind':'directory' if stat.S_ISDIR(info.st_mode) else 'file','size':info.st_size if stat.S_ISREG(info.st_mode) else 0})
                if stat.S_ISDIR(info.st_mode):
                    with os.scandir(path) as children:
                        for child in sorted(children,key=lambda c:c.name): walk(Path(child.path))
            walk(start)
        except (OSError,SafeError): issue='missing or unsupported resource'
        if issue: item.update(policy='blocker' if resource['required'] else 'exclude',reason=issue)
        result.append(item)
    return result

# Schema2 never inherits schema1's unbounded traversal or default exclusions.
def physical_identity(path):
    from .integrity import digest
    path=safe_path(path);s=path.lstat()
    return digest({'path':str(path),'device':s.st_dev,'inode':s.st_ino,'uid':s.st_uid,'mode':stat.S_IMODE(s.st_mode),'kind':stat.S_IFMT(s.st_mode),'nlink':None if stat.S_ISDIR(s.st_mode) else s.st_nlink})

def _leaf_identity(path):
    from .integrity import digest
    path=Path(path);path=safe_path(path.parent)/path.name;s=path.lstat()
    return digest({'path':str(path),'device':s.st_dev,'inode':s.st_ino,'uid':s.st_uid,'mode':stat.S_IMODE(s.st_mode),'kind':stat.S_IFMT(s.st_mode),'nlink':s.st_nlink})

def schema_contract(database_type,release):
    from .integrity import digest
    if database_type=='quarantine-schema2':
        from .quarantine import SCHEMA_CONTRACT
        return SCHEMA_CONTRACT
    return digest({'provider':'official-openclaw-v1','release':release,'role':database_type,'userVersion':20 if database_type=='global' else 25})

def _inspect_worker(request,result):
    """Fixed batch reader. Never runs in the controller holding SQLite locks."""
    import hashlib,time
    from .integrity import read_json,exclusive_json,fields
    from .transport import _snapshot
    try:
        value=read_json(request,max_bytes=8*1024*1024);fields(value,('files','budgets'))
        from .capture import validate
        b=value['budgets'];validate('Budget',b);files=value['files']
        if type(files) is not list or len(files)>b['max_entries']:raise SafeError('budget-exceeded')
        deadline=time.monotonic()+b['deadline_seconds'];total=0;results=[]
        for item in files:
            fields(item,('path','physical','snapshot','native','database_name'))
            path=safe_path(item['path']);info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise SafeError('path-unsafe')
            if physical_identity(path)!=item['physical'] or list(_snapshot(info))!=item['snapshot']:raise SafeError('source-drift')
            total+=info.st_size
            if total>b['max_source_bytes'] or time.monotonic()>deadline:raise SafeError('budget-exceeded')
            with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
                before=os.fstat(stream.fileno())
                if _snapshot(info)!=_snapshot(before):raise SafeError('source-drift')
                header=stream.read(16);sqlite=header==b'SQLite format 3\x00'
                if (sqlite or item['database_name']) and not item['native'] or item['native'] and not sqlite:raise SafeError('unknown-database')
                metadata=None
                if not item['native']:
                    h=hashlib.sha256(header);size=len(header)
                    for chunk in iter(lambda:stream.read(65536),b''):
                        size+=len(chunk)
                        if size>info.st_size or time.monotonic()>deadline:raise SafeError('budget-exceeded')
                        h.update(chunk)
                    if size!=info.st_size:raise SafeError('source-drift')
                    metadata={'bytes':size,'sha256':h.hexdigest()}
                if _snapshot(before)!=_snapshot(os.fstat(stream.fileno())):raise SafeError('source-drift')
            if physical_identity(path)!=item['physical'] or _snapshot(info)!=_snapshot(path.lstat()):raise SafeError('source-drift')
            results.append(metadata)
        value={'ok':True,'files':results}
        from .integrity import canonical
        if len(canonical(value))+1>b['max_command_bytes']:raise SafeError('budget-exceeded')
        exclusive_json(result,value)
    except BaseException as exc:
        code=str(exc) if type(exc) is SafeError and str(exc) in ('unknown-database','source-drift','path-unsafe','budget-exceeded') else 'backend-refused'
        try:exclusive_json(result,{'ok':False,'code':code})
        except BaseException:pass

def _inspect_contents(files,profile,policy,deadline):
    """One bounded isolated process for all header/hash reads, not per leaf."""
    import tempfile,sys,time
    from .capture_backends import run_bounded
    from .quarantine import _worker_environment
    from .integrity import contains,overlaps,canonical,exclusive_json,read_json,fields
    if not files:return []
    b=dict(policy['budgets']);b['deadline_seconds']=int(deadline-time.monotonic())
    if b['deadline_seconds']<1:raise SafeError('budget-exceeded')
    request={'files':files,'budgets':b}
    if len(canonical(request))+1>min(8*1024*1024,b['max_command_bytes'],b['max_scratch_bytes']):raise SafeError('budget-exceeded')
    parent=safe_path(Path(tempfile.gettempdir()).resolve())
    protected=[safe_path(r['source_path']) for r in profile['source']['roots']]+[safe_path(p) for p in policy['forbidden_roots']]+[safe_path(policy[k]) for k in ('output_root','audit_root')]
    if any(contains(p,parent) for p in protected):raise SafeError('path-unsafe')
    stage=Path(tempfile.mkdtemp(prefix='.trasporto-inventory-',dir=parent));identity=physical_identity(stage)
    try:
        if any(overlaps(p,stage) for p in protected):raise SafeError('path-unsafe')
        exclusive_json(stage/'request.json',request)
        program="import sys;sys.path.insert(0,sys.argv[1]);from trasporto.inventory import _inspect_worker;_inspect_worker(sys.argv[2],sys.argv[3])"
        argv=[str(Path(sys.executable).resolve()),'-I','-B','-c',program,str(Path(__file__).resolve().parent.parent),str(stage/'request.json'),str(stage/'result.json')]
        run_bounded(argv,stage/'worker-output',environment=_worker_environment(stage),cwd=stage,budgets=b,scratch_root=stage)
        value=read_json(stage/'result.json',max_bytes=b['max_command_bytes'])
        if type(value) is not dict or type(value.get('ok')) is not bool:raise SafeError('backend-refused')
        if not value['ok']:
            fields(value,('ok','code'))
            if value['code'] not in ('unknown-database','source-drift','path-unsafe','budget-exceeded','backend-refused'):raise SafeError('backend-refused')
            raise SafeError(value['code'])
        fields(value,('ok','files'))
        if type(value['files']) is not list or len(value['files'])!=len(files):raise SafeError('backend-refused')
        from .capture import validate
        for item,metadata in zip(files,value['files']):
            if item['native']:
                if metadata is not None:raise SafeError('backend-refused')
            else:
                if type(metadata) is not dict:raise SafeError('backend-refused')
                validate('File',dict(metadata,path='leaf'))
                if metadata['bytes']!=item['snapshot'][2]:raise SafeError('source-drift')
        return value['files']
    except OSError:raise SafeError('backend-refused') from None
    finally:
        # Never recursively remove an unknown/replaced path on uncertain cleanup.
        try:
            if physical_identity(stage)!=identity:raise SafeError('cleanup-unknown')
            for p in stage.iterdir():
                s=p.lstat()
                if p.name not in ('request.json','result.json','worker-output','worker-output.failure.json') or not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_nlink!=1:raise SafeError('cleanup-unknown')
            for p in stage.iterdir():p.unlink()
            stage.rmdir()
        except OSError:raise SafeError('cleanup-unknown') from None

def _inventory2(profile,*,binding,policy):
    import time,unicodedata
    from .capture import validate
    from .integrity import digest
    from .transport import _snapshot
    validate('Binding',binding);validate('Policy',policy)
    if binding!=policy['binding']:raise SafeError('binding-mismatch')
    b=policy['budgets'];deadline=time.monotonic()+b['deadline_seconds'];entries=[];databases=[];aliases=set();inodes=set();total=0;files=[];file_entries=[];directories=[]
    rootmap={r['id']:r for r in profile['source']['roots']}
    def check():
        if time.monotonic()>deadline:raise SafeError('budget-exceeded')
    for rid,rootreceipt in sorted(rootmap.items()):
        root=safe_path(rootreceipt['source_path']);rootstat=root.lstat()
        if not stat.S_ISDIR(rootstat.st_mode) or physical_identity(root)!=rootreceipt['identity_receipt_digest']:raise SafeError('source-drift')
        directories.append((root,rootreceipt['identity_receipt_digest'],rootstat.st_mtime_ns,rootstat.st_ctime_ns))
        resources=[r for r in profile['resources'] if r['key']['root_id']==rid];matched=set()
        def walk(path,depth):
            nonlocal total
            check()
            if depth>b['max_depth'] or len(entries)>=b['max_entries']:raise SafeError('budget-exceeded')
            info=path.lstat();initial_physical=_leaf_identity(path) if stat.S_ISLNK(info.st_mode) else physical_identity(path);rel=path.relative_to(root).as_posix();key={'root_id':rid,'path':rel}
            alias=(rid,unicodedata.normalize('NFC',rel).casefold())
            if alias in aliases:raise SafeError('path-unsafe')
            aliases.add(alias)
            if info.st_dev!=rootstat.st_dev or not stat.S_ISLNK(info.st_mode) and path.is_mount():raise SafeError('path-unsafe')
            candidates=[r for r in resources if rel==r['key']['path'] or rel.startswith(r['key']['path']+'/')]
            scaffold=[r for r in resources if r['key']['path'].startswith(rel+'/')]
            rule=max(candidates,key=lambda r:len(r['key']['path'])) if candidates else (sorted(scaffold,key=lambda r:r['id'])[0] if scaffold and stat.S_ISDIR(info.st_mode) else None)
            if rule is None:raise SafeError('unknown-database' if rel.endswith(('.sqlite','.sqlite3','.db','-wal','-shm','-journal')) else 'coverage-conflict')
            if rel==rule['key']['path']:matched.add(rule['id'])
            kind='directory' if stat.S_ISDIR(info.st_mode) else 'file' if stat.S_ISREG(info.st_mode) else 'symlink' if stat.S_ISLNK(info.st_mode) else None
            if kind is None:raise SafeError('path-unsafe')
            if kind=='symlink':
                if rule['disposition']!='external' or info.st_nlink!=1:raise SafeError('path-unsafe')
                target=os.readlink(path)
                if not target or len(target.encode('utf-8'))>4096:raise SafeError('path-unsafe')
                # Source-only typed policy/provenance; no target traversal or
                # claim that this attests external availability/readiness.
                link_digest=digest({'payload_utf8_hex':target.encode('utf-8').hex(),'policy_rule_id':rule['id'],'source_provenance_digest':binding['freeze']['provenance_digest']})
                if _leaf_identity(path)!=initial_physical:raise SafeError('source-drift')
                entries.append({'key':key,'kind':'symlink','bytes':len(target.encode('utf-8')),'mode':stat.S_IMODE(info.st_mode),'identity_digest':initial_physical,'nlink':info.st_nlink,'database_id':None,'link_payload_digest':link_digest,'disposition':'external','required':rule['required'],'policy_rule_id':rule['id']})
                return
            if kind=='file':
                identity=(info.st_dev,info.st_ino)
                if info.st_nlink!=1 or identity in inodes:raise SafeError('path-unsafe')
                inodes.add(identity);total+=info.st_size
                if total>b['max_source_bytes']:raise SafeError('budget-exceeded')
                native=rule['disposition']=='native-db' and rel==rule['key']['path']
                files.append({'path':str(path),'physical':initial_physical,'snapshot':list(_snapshot(info)),'native':native,'database_name':rel.endswith(('.sqlite','.sqlite3','.db'))});file_entries.append(len(entries))
                if native:
                    databases.append({'database_id':rule['id'],'key':key,'database_type':rule['database_type'],'agent_id':rule['agent_id'],'provider_id':rule['provider_id'],'schema_contract_digest':schema_contract(rule['database_type'],profile['source']['openclaw_version']),'required':rule['required']})
                # NonDB identity binds exact bytes without exposing bodies; native identity
                # deliberately does not pretend to be an atomic live-file hash.
                identity_digest=initial_physical # NonDB content binding filled by isolated batch below.
            else:identity_digest=physical_identity(path)
            entries.append({'key':key,'kind':kind,'bytes':info.st_size if kind=='file' else 0,'mode':stat.S_IMODE(info.st_mode),'identity_digest':identity_digest,'nlink':info.st_nlink,'database_id':rule['id'] if kind=='file' and rule['disposition']=='native-db' and rel==rule['key']['path'] else None,'link_payload_digest':None,'disposition':rule['disposition'] if candidates else 'non-db-base','required':rule['required'],'policy_rule_id':rule['id']})
            if kind=='directory':
                directories.append((path,identity_digest,info.st_mtime_ns,info.st_ctime_ns))
                with os.scandir(path) as children:names=sorted(child.name for child in children)
                for name in names:walk(path/name,depth+1)
                after=path.lstat()
                if physical_identity(path)!=identity_digest or (info.st_mtime_ns,info.st_ctime_ns)!=(after.st_mtime_ns,after.st_ctime_ns):raise SafeError('source-drift')
            elif physical_identity(path)!=initial_physical:raise SafeError('source-drift')
        with os.scandir(root) as children:names=sorted(child.name for child in children)
        for name in names:walk(root/name,1)
        if {r['id'] for r in resources if r['required']}-matched:raise SafeError('coverage-conflict')
        after=root.lstat()
        if physical_identity(root)!=rootreceipt['identity_receipt_digest'] or (rootstat.st_mtime_ns,rootstat.st_ctime_ns)!=(after.st_mtime_ns,after.st_ctime_ns):raise SafeError('source-drift')
    metadata=_inspect_contents(files,profile,policy,deadline)
    for item,index,content in zip(files,file_entries,metadata):
        path=safe_path(item['path'])
        if physical_identity(path)!=item['physical'] or list(_snapshot(path.lstat()))!=item['snapshot']:raise SafeError('source-drift')
        if not item['native']:entries[index]['identity_digest']=digest({'physical':item['physical'],'content':content})
    for path,identity,mtime,ctime in directories:
        s=path.lstat()
        if physical_identity(path)!=identity or (s.st_mtime_ns,s.st_ctime_ns)!=(mtime,ctime):raise SafeError('source-drift')
    entries.sort(key=lambda e:(e['key']['root_id'],e['key']['path']));databases.sort(key=lambda e:e['database_id'])
    result={'schema':'trasporto-source-inventory-v2','binding':binding,'observed':{'start':policy['now'],'end':policy['now']},'roots':profile['source']['roots'],'entries':entries,'databases':databases,'directory_metadata_digest':digest([{'key':e['key'],'mode':e['mode']} for e in entries if e['kind']=='directory'])}
    validate('Inventory',result);check();return result
