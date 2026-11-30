"""Fixed offline Git source capture and exact local-only reconstruction.

Supported repository states are deliberately narrow and fail closed. JSON never
selects an executable, shell fragment, environment variable or command tail.
"""
import copy,hashlib,os,re,stat,time,unicodedata
from pathlib import Path
from .integrity import SafeError,canonical,digest,fields,relative,safe_path,contains,overlaps,read_json
from .transport import _metadata,_executable,OwnedTree
from .layers import validate,_unique,_key
from .inventory import physical_identity

def tool_metadata(path, *, deadline=None):
    """Pinned operator executable identity; system binary hardlinks are inert.

    This is deliberately separate from single-link payload/key validation.
    """
    from .transport import _snapshot
    if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
    path=safe_path(path);initial=path.lstat()
    if not stat.S_ISREG(initial.st_mode) or not initial.st_mode&0o111 or initial.st_size>128*1024*1024:raise SafeError('capability-unaccepted')
    h=hashlib.sha256();total=0
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
        before=os.fstat(stream.fileno())
        while True:
            if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
            block=stream.read(65536)
            if not block:break
            total+=len(block)
            if total>128*1024*1024:raise SafeError('budget-exceeded')
            h.update(block)
            if deadline is not None and time.monotonic()>=deadline:raise SafeError('budget-exceeded')
        after=os.fstat(stream.fileno())
    if _snapshot(initial)!=_snapshot(before) or _snapshot(before)!=_snapshot(after) or _snapshot(after)!=_snapshot(path.lstat()):raise SafeError('source-drift')
    return {'bytes':total,'sha256':h.hexdigest()}

CONFIG_POLICY=digest({'schema':'trasporto-inert-git-config-v1','keys':['remote.*.url','remote.*.fetch','branch.*.remote','branch.*.merge'],'execution':False})

def _path(value):
    relative(value)
    if any(p.casefold()=='.git' for p in value.split('/')) or '\n' in value or '\r' in value or '\t' in value or '"' in value or value.casefold().endswith(('.sqlite','.sqlite3','.db','-wal','-shm','-journal','.lock')):raise SafeError('path-unsafe')
    return value

def validate_patch_paths(data):
    if not isinstance(data,bytes):raise SafeError('invalid-schema')
    try:text=data.decode('utf-8')
    except UnicodeError:raise SafeError('unsupported-git-state') from None
    for line in text.splitlines():
        if line.startswith('diff --git '):
            value=line[11:]
            if value.count(' b/')!=1 or not value.startswith('a/'):raise SafeError('path-unsafe')
            left,right=value.split(' b/');_path(left[2:]);_path(right)
        elif line.startswith(('--- ','+++ ')):
            value=line[4:]
            if value=='/dev/null':continue
            if not value.startswith(('a/','b/')):raise SafeError('path-unsafe')
            _path(value[2:].removesuffix('\t'))
        elif line.startswith(('rename from ','rename to ','copy from ','copy to ')):_path(line.split(' ',2)[2])
        elif line.startswith('Binary files '):raise SafeError('unsupported-git-state')
    return True

def validate_index_records(data):
    seen=set()
    if not isinstance(data,bytes) or data and not data.endswith(b'\x00'):raise SafeError('unsupported-git-state')
    for record in data.split(b'\x00'):
        if not record:continue
        head,sep,name=record.partition(b'\t')
        if not sep or not re.fullmatch(b'100(?:644|755) [0-9a-f]{40} 0',head) or head.split()[1]==b'0'*40:raise SafeError('unsupported-git-state')
        try:path=_path(name.decode('utf-8'))
        except UnicodeError:raise SafeError('unsupported-git-state') from None
        if Path(path).name in ('.gitattributes','.gitmodules'):raise SafeError('unsupported-git-state')
        alias=unicodedata.normalize('NFC',path).casefold()
        if alias in seen:raise SafeError('path-unsafe')
        seen.add(alias)
    return True

def validate_status_records(data):
    if not isinstance(data,bytes) or data and not data.endswith(b'\x00'):raise SafeError('unsupported-git-state')
    records=iter(data.split(b'\x00'))
    for record in records:
        if not record:continue
        if len(record)<4 or record[2:3]!=b' ' or any(c not in b' MADRC?!' for c in record[:2]):raise SafeError('unsupported-git-state')
        try:
            _path(record[3:].decode('utf-8'))
            if b'R' in record[:2] or b'C' in record[:2]:_path(next(records).decode('utf-8'))
        except (UnicodeError,StopIteration):raise SafeError('unsupported-git-state') from None
    return True

def _ref(value):
    if not isinstance(value,str) or not value.startswith(('refs/heads/','refs/tags/','refs/remotes/')) or not re.fullmatch(r'refs/[A-Za-z0-9_./-]+',value) or '..' in value or '@{' in value or value.endswith(('/','.','.lock')) or '//' in value:raise SafeError('unsupported-git-state')
    return value

def _config_key(key,value):
    match=re.fullmatch(r'(remote|branch)\.([A-Za-z0-9_/-]+)\.(url|fetch|remote|merge)',key)
    if not match:raise SafeError('unsupported-git-config')
    kind,name,field=match.groups()
    if any(c in value for c in ('\n','\r','\x00')) or len(value)>4096:raise SafeError('unsupported-git-config')
    if kind=='remote' and field=='url':
        if not (re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9_./-]+',value) or re.fullmatch(r'ssh://[A-Za-z0-9.-]+/[A-Za-z0-9_./-]+',value)):raise SafeError('unsupported-git-config')
    elif kind=='remote' and field=='fetch':
        if value!='+refs/heads/*:refs/remotes/'+name+'/*':raise SafeError('unsupported-git-config')
    elif kind=='branch' and field=='merge':_ref(value)
    elif kind=='branch' and field=='remote':
        if not re.fullmatch(r'[A-Za-z0-9_.-]+',value):raise SafeError('unsupported-git-config')
    else:raise SafeError('unsupported-git-config')

class GitBackend:
    def __init__(self,executable,*,tool_sha256,environment,timeout,max_stdout_bytes,execution_context,scratch_parent,budgets):
        from .capture import CaptureExecutionContext,validate as cvalidate
        self.executable=safe_path(executable);self.tool_sha256=tool_sha256
        if type(execution_context) is not CaptureExecutionContext or type(environment) is not dict or type(timeout) is not int or not 0<timeout<=3600 or type(max_stdout_bytes) is not int or max_stdout_bytes<1:raise SafeError('capability-unaccepted')
        allowed={'HOME','TMPDIR','XDG_CONFIG_HOME','XDG_STATE_HOME','XDG_CACHE_HOME','PATH','LANG','TZ'}
        if set(environment)-allowed or any(type(v) is not str for v in environment.values()):raise SafeError('capability-unaccepted')
        cvalidate('Budget',budgets);self.budgets=copy.deepcopy(budgets);self.execution=execution_context;self.scratch=safe_path(scratch_parent);self.timeout=timeout;self.max_stdout=max_stdout_bytes;self.environment=dict(environment)
        self.environment.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null',GIT_TERMINAL_PROMPT='0',GIT_OPTIONAL_LOCKS='0',GIT_ATTR_NOSYSTEM='1',GIT_PAGER='cat',LC_ALL='C.UTF-8')
        self.deadline=time.monotonic()+budgets['deadline_seconds'];self.check_identity()
    def check_identity(self):
        if tool_metadata(self.executable,deadline=self.deadline)['sha256']!=self.tool_sha256:raise SafeError('capability-unaccepted')
    def current(self,binding,phase,policy):
        from .layers import check_packet
        if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
        self.check_identity()
        if binding!=self.execution.binding:raise SafeError('binding-mismatch')
        if not all(callable(f) for f in (self.execution.current_reader,self.execution.freeze_observer,self.execution.clock)):raise SafeError('capability-unaccepted')
        check_packet(binding,deadline=self.deadline);result=self.execution.check_current(binding,phase,policy)
        if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
        return result
    def _command(self,args,*,cwd,file_protocol=False,stdin=None):
        from .capture_backends import run_bounded
        self.check_identity();remaining=self.deadline-time.monotonic()
        if remaining<1:raise SafeError('budget-exceeded')
        watch=getattr(self,'watch_root',None);parent=watch if watch is not None else self.scratch;tree=OwnedTree(parent,prefix='.trasporto-git-command-');out=tree.root/'stdout'
        base=[str(self.executable),'-c','core.hooksPath=/dev/null','-c','credential.helper=','-c','protocol.allow=never','-c','core.fsmonitor=false','-c','core.attributesFile=/dev/null','-c','core.quotePath=false','-c','core.pager=cat','-c','diff.external=','-c','diff.renames=false','-c','diff.autoRefreshIndex=false']
        if file_protocol:base+=['-c','protocol.file.allow=always']
        try:
            # Fixed commands never use stdin; patch input is a verified exact file.
            if stdin is not None:raise SafeError('backend-refused')
            b=dict(self.budgets,deadline_seconds=min(self.timeout,int(remaining)),max_command_bytes=min(self.max_stdout,self.budgets['max_command_bytes']))
            run_bounded(base+list(args),out,environment=self.environment,cwd=cwd,budgets=b,scratch_root=watch if watch is not None else tree.root,owned_ledger=tree)
            if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
            tree.register(out);data=out.read_bytes()
            if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
            return data
        finally:
            # Only fixed executor-created diagnostics are admissible here.
            for name in ('stdout','stdout.failure.json'):
                p=tree.root/name
                if p.exists():tree.register(p)
            tree.cleanup(deadline=self.deadline)
    def verify_bundle(self,bundle,worktrees=()):
        tree=OwnedTree(getattr(self,'watch_root',None) or self.scratch,prefix='.trasporto-bundle-verify-')
        try:
            self._command(['init','--bare','--template=',str(tree.root/'repository')],cwd=tree.root)
            tree.adopt();self._command(['bundle','verify',str(bundle)],cwd=tree.root/'repository')
            self._command(['bundle','unbundle',str(bundle)],cwd=tree.root/'repository');tree.adopt()
            for wt in worktrees:self._base_paths(tree.root/'repository',wt['head'])
        finally:
            tree.adopt();tree.cleanup()
    def _admin(self,path,main=None):
        if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
        path=safe_path(path);dot=path/'.git';s=dot.lstat()
        if stat.S_ISDIR(s.st_mode):
            if main is not None and dot!=main:raise SafeError('unsupported-git-state')
            return dot,dot
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or main is None or s.st_size>4096:raise SafeError('unsupported-git-state')
        raw=dot.read_text('utf-8')
        if not raw.startswith('gitdir: ') or raw.count('\n')!=1:raise SafeError('unsupported-git-state')
        pointer=raw[8:].strip();admin=safe_path(pointer if pointer.startswith('/') else os.path.normpath(str(path/pointer)))
        if not contains(main/'worktrees',admin,strict=True):raise SafeError('path-unsafe')
        if (admin/'commondir').read_text().strip()!='../..':raise SafeError('unsupported-git-state')
        if safe_path((admin/'gitdir').read_text().strip())!=dot:raise SafeError('path-unsafe')
        return main,admin
    def _config(self,main,admin):
        records={};defaults={'core.repositoryformatversion':{'0'},'core.filemode':{'true','false'},'core.bare':{'false'},'core.logallrefupdates':{'true'},'core.ignorecase':{'true','false'},'core.precomposeunicode':{'true','false'},'extensions.worktreeconfig':{'true'}}
        for config in [main/'config',admin/'config.worktree'] if admin!=main else [main/'config',main/'config.worktree']:
            if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
            if not config.exists():continue
            if _metadata(config,1024*1024,deadline=self.deadline)['bytes']>1024*1024:raise SafeError('budget-exceeded')
            raw=self._command(['config','--no-includes','--null','--file',str(config),'--list'],cwd=self.scratch)
            for record in raw.split(b'\x00'):
                if time.monotonic()>=self.deadline:raise SafeError('budget-exceeded')
                if not record:continue
                key,sep,value=record.partition(b'\n')
                if not sep:raise SafeError('unsupported-git-config')
                try:key=key.decode('utf-8');value=value.decode('utf-8')
                except UnicodeError:raise SafeError('unsupported-git-config') from None
                if key in defaults:
                    if value not in defaults[key]:raise SafeError('unsupported-git-config')
                    continue
                _config_key(key,value);records.setdefault(key,[]).append(value)
        return [{'key':k,'values':v} for k,v in sorted(records.items())]
    def _preflight(self,path,main=None):
        main,admin=self._admin(path,main);config=self._config(main,admin)
        for p in [main/'shallow',main/'objects/info/alternates',main/'info/grafts',admin/'info/sparse-checkout',main/'info/sparse-checkout',main/'info/attributes']:
            if p.exists() and p.stat().st_size:raise SafeError('unsupported-git-state')
        count=0
        for root in (main,admin):
            for directory,dirs,files in os.walk(root,followlinks=False):
                if len(Path(directory).relative_to(root).parts)>self.budgets['max_depth']:raise SafeError('budget-exceeded')
                for name in dirs+files:
                    count+=1
                    if count>self.budgets['max_entries']:raise SafeError('budget-exceeded')
                    p=Path(directory)/name;s=p.lstat()
                    if stat.S_ISLNK(s.st_mode) or not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)) or stat.S_ISREG(s.st_mode) and s.st_nlink!=1:raise SafeError('unsupported-git-state')
                    if name.endswith('.promisor') or name=='index.lock':raise SafeError('unsupported-git-state')
        # The unsafe-config refusal above is deliberately BEFORE every status/diff.
        if self._command(['rev-parse','--show-object-format'],cwd=path).strip()!=b'sha1':raise SafeError('unsupported-git-state')
        refs=self._refs(path)
        if any(not r['name'].startswith(('refs/heads/','refs/tags/','refs/remotes/')) for r in refs):raise SafeError('unsupported-git-state')
        self._base_paths(path,self._command(['rev-parse','HEAD'],cwd=path).decode('ascii').strip())
        index=self._command(['ls-files','--stage','-z'],cwd=path);validate_index_records(index)
        for record in index.split(b'\x00'):
            if not record:continue
            head,sep,name=record.partition(b'\t')
            if not sep or not re.fullmatch(b'100(?:644|755) [0-9a-f]{40} 0',head) or head.split()[1]==b'0'*40:raise SafeError('unsupported-git-state')
            _path(name.decode('utf-8'));self._blob_prefix(path,head.split()[1].decode('ascii'))
        flags=self._command(['ls-files','-v','-z'],cwd=path)
        if any(r and r[:2]!=b'H ' for r in flags.split(b'\x00')):raise SafeError('unsupported-git-state')
        # intent-to-add has a real empty blob OID in some Git versions.
        if self._command(['diff','--raw','--cached','--ita-visible-in-index','--no-ext-diff','--no-textconv'],cwd=path)!=self._command(['diff','--raw','--cached','--ita-invisible-in-index','--no-ext-diff','--no-textconv'],cwd=path):raise SafeError('unsupported-git-state')
        if self._command(['ls-files','--others','--ignored','--exclude-standard','-z'],cwd=path):raise SafeError('unsupported-git-state')
        for directory,dirs,files in os.walk(path,followlinks=False):
            dirs[:]=[d for d in dirs if d!='.git']
            for name in files:
                p=Path(directory)/name
                if name=='.git':continue
                _path(p.relative_to(path).as_posix());s=p.lstat()
                if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)>0o777:raise SafeError('unsupported-git-state')
                if name in ('.gitattributes','.gitmodules'):raise SafeError('unsupported-git-state')
                with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
                    header=stream.read(128)
                    if header.startswith(b'SQLite format 3\x00'):raise SafeError('unknown-database')
                    if header.startswith(b'version https://git-lfs.github.com/spec/v1'):raise SafeError('unsupported-git-state')
        return main,admin,config
    def _blob_prefix(self,path,oid):
        if not re.fullmatch('[a-f0-9]{40}',oid):raise SafeError('unsupported-git-state')
        if not hasattr(self,'_blob_cache'):self._blob_cache={}
        if oid not in self._blob_cache:
            value=self._command(['cat-file','blob',oid],cwd=path);header=value[:128]
            if header.startswith(b'SQLite format 3\x00'):raise SafeError('unknown-database')
            if header.startswith(b'version https://git-lfs.github.com/spec/v1'):raise SafeError('unsupported-git-state')
            self._blob_cache[oid]=header
        return self._blob_cache[oid]
    def _base_paths(self,path,head):
        if not re.fullmatch('[0-9a-f]{40}',head):raise SafeError('unsupported-git-state')
        data=self._command(['ls-tree','-r','-z',head],cwd=path)
        for record in data.split(b'\x00'):
            if not record:continue
            info,sep,name=record.partition(b'\t')
            if not sep or not re.fullmatch(b'100(?:644|755) blob [0-9a-f]{40}',info):raise SafeError('unsupported-git-state')
            relative_name=_path(name.decode('utf-8'))
            if Path(relative_name).name in ('.gitattributes','.gitmodules'):raise SafeError('unsupported-git-state')
            self._blob_prefix(path,info.split()[2].decode('ascii'))
        return True
    def _refs(self,path):
        raw=self._command(['for-each-ref','--format=%(refname)%00%(objectname)%00%(upstream)%00%(symref)'],cwd=path);result=[]
        for line in raw.splitlines():
            name,oid,upstream,symbolic=line.decode('utf-8').split('\x00')
            _ref(name)
            if upstream:_ref(upstream)
            if symbolic:_ref(symbolic)
            result.append({'name':name,'oid':oid,'upstream':upstream or None,'symbolic_target':symbolic or None})
        return result
    def _state(self,path):
        head=self._command(['rev-parse','HEAD'],cwd=path).decode().strip();branch=self._command(['rev-parse','--abbrev-ref','HEAD'],cwd=path).decode().strip();branch=None if branch=='HEAD' else 'refs/heads/'+branch
        commands={'index_records':['ls-files','--stage','-z'],'status_records':['status','--porcelain=v1','-z','--untracked-files=all'],'index_patch':['diff','--cached','--binary','--full-index','--no-ext-diff','--no-textconv'],'worktree_patch':['diff','--binary','--full-index','--no-ext-diff','--no-textconv']}
        state={k:self._command(v,cwd=path) for k,v in commands.items()}
        validate_index_records(state['index_records']);validate_status_records(state['status_records']);validate_patch_paths(state['index_patch']);validate_patch_paths(state['worktree_patch']);return head,branch,state

def _source_paths(profile,policy):
    roots={r['id']:safe_path(r['source_path']) for r in profile['source']['roots']};seen=[];result=[]
    for repo in policy['repositories']:
        work=[]
        for wt in repo['worktrees']:
            k=wt['location'];_path(k['path'])
            if k['root_id'] not in roots:raise SafeError('coverage-conflict')
            p=safe_path(roots[k['root_id']]/k['path'])
            if any(overlaps(p,q) for q in seen):raise SafeError('path-unsafe')
            seen.append(p);work.append((wt,p))
        result.append((repo,work))
    return result

def _source_inventory_stable(before,after):
    """Only exact official DB audit sidecars may appear after S04 capture.

    Constructor-bound freeze observation separately verifies native logical rows
    and the permitted audit watermark. No business/Git byte drift is accepted.
    """
    for k in ('schema','binding','observed','roots','databases','directory_metadata_digest'):
        if before[k]!=after[k]:raise SafeError('source-drift')
    a={_key(e['key']):e for e in before['entries']};z={_key(e['key']):e for e in after['entries']}
    allowed={(d['key']['root_id'],d['key']['path']+suffix) for d in before['databases'] if d['provider_id']=='official-openclaw-v1' for suffix in ('-wal','-shm','-journal')}
    if set(a)-set(z) or set(z)-set(a)-allowed:raise SafeError('source-drift')
    for k in a.keys()&z.keys():
        if k in allowed:continue
        left,right=copy.deepcopy(a[k]),copy.deepcopy(z[k])
        # macOS directory link counts include fixed added sidecar entries.
        if left['kind']=='directory':left.pop('nlink');right.pop('nlink')
        if left!=right:raise SafeError('source-drift')
    return True

def capture_repositories(profile, inventory, *, capture, policy, backend):
    from .layers import _capture_source,_source_inventory,validate_inventory_extension
    from .capture import validate_capture_profile,_inventory_contract
    from .quarantine import _directory_sync
    from .archive import _publish
    begun=time.monotonic()
    validate('SourcePolicy',policy);validate_capture_profile(profile);_inventory_contract(profile,inventory)
    if type(backend) is not GitBackend or policy['binding']!=inventory['binding'] or policy['capture_policy']['binding']!=inventory['binding'] or policy['git_configuration_policy_digest']!=CONFIG_POLICY:raise SafeError('binding-mismatch')
    b=policy['capture_policy']['budgets'];backend.deadline=begun+b['deadline_seconds']
    backend.current(policy['binding'],'before-git-capture-inputs',policy['capture_policy'])
    for receipt in inventory['roots']:
        if stat.S_IMODE(safe_path(receipt['source_path']).lstat().st_mode)>0o777:raise SafeError('unsupported-source-mode')
    root,cs=_capture_source(capture,policy,deadline=backend.deadline)
    baseplan=read_json(root/'capture-plan.json');baseprofile=baseplan['inputs']['profile'];baseinventory=baseplan['inputs']['inventory'];validate_inventory_extension(profile,inventory,base_profile=baseprofile,base_inventory=baseinventory)
    _unique(policy['repositories'],lambda r:r['repository_id'])
    for repository in policy['repositories']:_unique(repository['worktrees'],lambda w:w['worktree_id'])
    _unique(policy.get('delta_keys',[]),_key)
    source=_source_paths(profile,policy);output=safe_path(policy['output_root'])
    if output.exists() or any(overlaps(output,p) for p in [root,*[r['source_path'] for r in inventory['roots']],*policy['capture_policy']['forbidden_roots']]):raise SafeError('path-unsafe')
    backend.current(policy['binding'],'before-git-capture',policy['capture_policy'])
    _source_inventory_stable(inventory,_source_inventory(profile,binding=policy['binding'],policy=policy['capture_policy'],deadline=backend.deadline))
    prepared=[]
    for repo,work in source:
        main=None;config=None;states=[]
        for wt,p in work:
            original=next((e for e in inventory['entries'] if e['key']==wt['location']),None)
            if original is None or original['kind']!='directory' or original['disposition']!='git-base':raise SafeError('coverage-conflict')
            m,a,c=backend._preflight(p,main);main=m
            if config is None:config=c
            elif config!=c:raise SafeError('unsupported-git-config')
            states.append((wt,p,backend._state(p)))
        if backend._command(['worktree','list','--porcelain','-z'],cwd=work[0][1]).count(b'worktree ')!=len(work):raise SafeError('coverage-conflict')
        prepared.append((repo,work,states,main,config,backend._refs(work[0][1])))
    backend.execution.namespace_guard(output.parent,None,'before-source-supplement')
    tree=OwnedTree(output.parent,prefix='.trasporto-git-capture-');published=False;backend.watch_root=tree.root;files=[];specs=[];layers=[];start=backend.execution.clock();sourceentries={_key(e['key']):e for e in inventory['entries']}
    def record(path):
        f={'path':path.relative_to(tree.root).as_posix(),**_metadata(path,b['max_artifact_bytes'],deadline=backend.deadline)};files.append(f);return f
    def write(name,data):return record(tree.write('supplement/'+name,data))
    try:
        for repo,work,states,main,config,refs in prepared:
            rid=repo['repository_id'];tree.mkdir('supplement');bundle=tree.root/'supplement'/(rid+'.bundle')
            backend._command(['bundle','create',str(bundle),'--all',*[s[2][0] for s in states]],cwd=work[0][1]);tree.register(bundle);bf=record(bundle);backend._command(['bundle','verify',str(bundle)],cwd=work[0][1]);wts=[];layerentries=[];payloads=[bf]
            for wt,p,(head,branch,state) in states:
                wid=wt['worktree_id'];descriptors={k:write(rid+'-'+wid+'-'+k+'.bin',v) for k,v in state.items()};payloads.extend(descriptors.values());final=[]
                for directory,dirs,names in os.walk(p,followlinks=False):
                    dirs[:]=[d for d in dirs if d!='.git']
                    for name in sorted(dirs+names):
                        path=Path(directory)/name
                        if name=='.git':continue
                        rel=path.relative_to(p).as_posix();_path(rel);key={'root_id':wt['location']['root_id'],'path':wt['location']['path']+'/'+rel};e=sourceentries.get(_key(key))
                        if e is None or e['disposition']!='git-base':raise SafeError('coverage-conflict')
                        f=None
                        if path.is_file():
                            metadata=_metadata(path,b['max_artifact_bytes'],deadline=backend.deadline);physical=physical_identity(path)
                            if digest({'physical':physical,'content':metadata})!=e['identity_digest']:raise SafeError('source-drift')
                            copied=tree.copy_file('supplement/'+rid+'-'+wid+'-file-'+str(len(final))+'.bin',path,limit=b['max_artifact_bytes'],deadline=backend.deadline);f=record(copied)
                            if physical_identity(path)!=physical or {k:f[k] for k in ('bytes','sha256')}!=metadata:raise SafeError('source-drift')
                        if f:payloads.append(f)
                        entry={'key':key,'kind':e['kind'],'bytes':e['bytes'],'mode':e['mode'],'sha256':f['sha256'] if f else None,'payload_path':f['path'] if f else None,'link_target':None,'source_archive_member':None,'authority':'git-base','database_id':None,'base_entry_sha256':None,'policy_rule_id':e['policy_rule_id']};final.append(entry)
                baseentry=sourceentries.get(_key(wt['location']))
                if baseentry is None:raise SafeError('coverage-conflict')
                final.append({'key':wt['location'],'kind':'directory','bytes':0,'mode':baseentry['mode'],'sha256':None,'payload_path':None,'link_target':None,'source_archive_member':None,'authority':'git-base','database_id':None,'base_entry_sha256':None,'policy_rule_id':baseentry['policy_rule_id']});final.sort(key=lambda e:_key(e['key']))
                tracked=backend._command(['ls-tree','-r','--name-only','-z',head],cwd=p).split(b'\x00');existing={e['key']['path'].removeprefix(wt['location']['path']+'/') for e in final};tombstones=[]
                for name in tracked:
                    if name:
                        rel=_path(name.decode('utf-8'))
                        if rel not in existing:tombstones.append({'root_id':wt['location']['root_id'],'path':wt['location']['path']+'/'+rel})
                untracked=write(rid+'-'+wid+'-untracked.json',canonical([e for e in final if e['kind']=='file'])+b'\n');payloads.append(untracked)
                wts.append({'worktree_id':wid,'location':wt['location'],'head':head,'branch':branch,**descriptors,'untracked_layer':untracked,'final_entries':final,'tombstones':tombstones});layerentries.extend(final)
            spec={'schema':'trasporto-git-restore-v1','binding':policy['binding'],'repository_id':rid,'bundle':bf,'refs':refs,'config':config,'configuration_policy_digest':CONFIG_POLICY,'worktrees':wts,'object_format':'sha1','supported_shape':'ordinary-full-nonsparse-no-filters-v1','source_inventory_digest':digest(inventory),'source_capture_interval':{'start':start,'end':backend.execution.clock()}}
            validate('GitSpec',spec);sf=write(rid+'.git.json',canonical(spec)+b'\n');payloads.append(sf);specs.append(spec)
            layer={'schema':'trasporto-layer-manifest-v1','binding':policy['binding'],'layer_id':'git-'+rid,'kind':'git-base','sequence':2+len(layers),'native_generation_sha256':cs['native_generation']['sha256'],'official_archive_sha256':None,'entry_manifest_digest':digest(layerentries),'entries':layerentries,'payloads':payloads,'state':'raw_audit_only'}
            from .capture import validate as cv
            cv('Layer',layer);layers.append(write(rid+'.layer.json',canonical(layer)+b'\n'))
        # Explicit optional exact-base overlays; base-less delta is unsupported.
        prior={_key(e['key']):e for ref in cs['layers'] for e in read_json(root/ref['filename'])['entries']}
        deltaentries=[];deltapayloads=[];linkentries=[]
        for key in policy.get('delta_keys',[]):
            old=prior.get(_key(key));e=sourceentries.get(_key(key))
            if old is None or e is None or old['kind']!='file' or old['database_id'] is not None or e['disposition']!='non-db-base':raise SafeError('delta-base-required')
            sourcepath=next(safe_path(r['source_path']) for r in inventory['roots'] if r['id']==key['root_id'])/key['path'];_path(key['path']);metadata=_metadata(sourcepath,b['max_artifact_bytes'],deadline=backend.deadline);physical=physical_identity(sourcepath)
            if digest({'physical':physical,'content':metadata})!=e['identity_digest']:raise SafeError('source-drift')
            copied=tree.copy_file('supplement/delta-'+str(len(deltaentries))+'.bin',sourcepath,limit=b['max_artifact_bytes'],deadline=backend.deadline);f=record(copied);deltapayloads.append(f)
            if physical_identity(sourcepath)!=physical:raise SafeError('source-drift')
            deltaentries.append(dict(old,authority='ordered-non-db-delta',base_entry_sha256=old['sha256'],sha256=f['sha256'],bytes=f['bytes'],payload_path=f['path'],source_archive_member=None))
        for e in inventory['entries']:
            if e['disposition']=='delta' and e['required']:raise SafeError('delta-base-required')
            if e['kind']=='directory' and e['disposition']=='external':
                linkentries.append({'key':e['key'],'kind':'directory','bytes':0,'mode':e['mode'],'sha256':None,'payload_path':None,'link_target':None,'source_archive_member':None,'authority':'external-link','database_id':None,'base_entry_sha256':None,'policy_rule_id':e['policy_rule_id']});continue
            if e['kind']!='symlink':continue
            if e['disposition']!='external':raise SafeError('path-unsafe')
            base=next(safe_path(r['source_path']) for r in inventory['roots'] if r['id']==e['key']['root_id']);path=base/e['key']['path'];target=os.readlink(path)
            from .inventory import _leaf_identity
            if _leaf_identity(path)!=e['identity_digest'] or digest({'payload_utf8_hex':target.encode('utf-8').hex(),'policy_rule_id':e['policy_rule_id'],'source_provenance_digest':inventory['binding']['freeze']['provenance_digest']})!=e['link_payload_digest']:raise SafeError('source-drift')
            linkentries.append({'key':e['key'],'kind':'symlink','bytes':e['bytes'],'mode':e['mode'],'sha256':None,'payload_path':None,'link_target':target,'source_archive_member':None,'authority':'external-link','database_id':None,'base_entry_sha256':None,'policy_rule_id':e['policy_rule_id']})
        for kind,entries,ps in [('non-db-delta',deltaentries,deltapayloads),('external-links',linkentries,[])]:
            if not entries:continue
            layer={'schema':'trasporto-layer-manifest-v1','binding':policy['binding'],'layer_id':kind,'kind':kind,'sequence':2+len(layers),'native_generation_sha256':cs['native_generation']['sha256'],'official_archive_sha256':None,'entry_manifest_digest':digest(entries),'entries':entries,'payloads':ps,'state':'raw_audit_only'}
            from .capture import validate as cv
            cv('Layer',layer);layers.append(write(kind+'.layer.json',canonical(layer)+b'\n'))
        from .coverage import reconcile_layers
        complete=[read_json(root/ref['filename']) for ref in cs['layers']]+[read_json(tree.root/f['path']) for f in layers]
        coverage=reconcile_layers(inventory,complete,policy=dict(policy['capture_policy'],coverage_scope='restore-complete'))
        if coverage['blockers']:raise SafeError('coverage-conflict')
        # Every source byte/index/config/ref identity must remain unchanged.
        for repo,work,states,main,config,refs in prepared:
            if backend._refs(work[0][1])!=refs:raise SafeError('source-drift')
            for wt,p,state in states:
                if backend._state(p)!=state or backend._config(main,backend._admin(p,main)[1])!=config:raise SafeError('source-drift')
        _source_inventory_stable(inventory,_source_inventory(profile,binding=policy['binding'],policy=policy['capture_policy'],deadline=backend.deadline))
        backend.current(policy['binding'],'before-git-supplement-publication',policy['capture_policy']);backend.execution.namespace_guard(output.parent,None,'before-source-supplement-publication')
        result={'schema':'trasporto-source-supplement-v1','binding':policy['binding'],'capture_set':{'path':'capture-set.json',**_metadata(root/'capture-set.json',8*1024*1024,deadline=backend.deadline)},'inventory_digest':digest(inventory),'profile_digest':digest(profile),'profile':profile,'inventory':inventory,'root_metadata':[{'root_id':r['id'],'mode':stat.S_IMODE(safe_path(r['source_path']).lstat().st_mode)} for r in inventory['roots']],'base_profile':baseprofile,'base_inventory':baseinventory,'layers':layers,'git_specs':specs,'files':files,'interval':{'start':start,'end':backend.execution.clock()},'activation_allowed':False,'writers_started':[]};validate('SourceSupplement',result)
        tree.write('supplement/source-supplement.json',canonical(result)+b'\n');_source_inventory_stable(inventory,_source_inventory(profile,binding=policy['binding'],policy=policy['capture_policy'],deadline=backend.deadline));tree.assert_exact();_directory_sync(tree.root);_publish(tree.root,output);published=True;_directory_sync(output.parent);backend.watch_root=None
        return {'root':str(output),'document':result}
    except BaseException:
        backend.watch_root=None
        if published:raise SafeError('publication-unknown') from None
        if tree.root.exists():tree.cleanup(deadline=backend.deadline)
        raise

def validate_git_specs(specs, *, staging, policy):
    if type(specs) is not list or len(specs)>1000:raise SafeError('invalid-schema')
    staging=safe_path(staging);seen=[]
    for spec in specs:
        validate('GitSpec',spec)
        if spec['configuration_policy_digest']!=CONFIG_POLICY or spec['configuration_policy_digest']!=policy['git_configuration_policy_digest']:raise SafeError('unsupported-git-config')
        _unique(spec['refs'],lambda r:r['name']);_unique(spec['worktrees'],lambda w:w['worktree_id'])
        refmap={r['name']:r for r in spec['refs']}
        for r in spec['refs']:
            _ref(r['name']);_ref(r['upstream']) if r['upstream'] else None
            visited=set();current=r
            while current['symbolic_target'] is not None:
                target=_ref(current['symbolic_target'])
                if target in visited or target not in refmap or refmap[target]['oid']!=r['oid']:raise SafeError('unsupported-git-state')
                visited.add(target);current=refmap[target]
        for c in spec['config']:
            for v in c['values']:_config_key(c['key'],v)
        for wt in spec['worktrees']:
            _path(wt['location']['path']);path=staging/wt['location']['root_id']/wt['location']['path']
            if any(overlaps(path,p) for p in seen):raise SafeError('path-unsafe')
            seen.append(path)
            for e in wt['final_entries']:
                _path(e['key']['path'])
                if Path(e['key']['path']).name in ('.gitattributes','.gitmodules'):raise SafeError('unsupported-git-state')
                if e['kind'] not in ('file','directory') or e['database_id'] is not None or e['authority']!='git-base' or e['key']['root_id']!=wt['location']['root_id'] or not (e['key']['path']==wt['location']['path'] or e['key']['path'].startswith(wt['location']['path']+'/')):raise SafeError('path-unsafe')
            for k in wt['tombstones']:_path(k['path'])
    return {'repositories':copy.deepcopy(specs),'blockers':[]}

def restore_repositories(specs, *, staging, backend):
    """Restore exact local refs/index/worktree from already authenticated payloads.

    backend.payload_root and policy are bound by the Restore execution context,
    never by a received GitSpec. No remote fetch or source admin pointer reuse.
    """
    from .quarantine import _directory_sync
    if type(backend) is not GitBackend or not hasattr(backend,'payload_root') or not hasattr(backend,'restore_policy'):raise SafeError('capability-unaccepted')
    validate_git_specs(specs,staging=staging,policy=backend.restore_policy);staging=safe_path(staging);payload=safe_path(backend.payload_root);results=[]
    # Complete input/patch/path preflight precedes any clone or directory writes.
    for spec in specs:
        descriptors=[spec['bundle']]
        for wt in spec['worktrees']:
            descriptors += [wt[k] for k in ('index_records','status_records','index_patch','worktree_patch','untracked_layer')]
            validate_index_records((payload/wt['index_records']['path']).read_bytes());validate_status_records((payload/wt['status_records']['path']).read_bytes())
            for domain in ('index_patch','worktree_patch'):validate_patch_paths((payload/wt[domain]['path']).read_bytes())
            for e in wt['final_entries']:
                if e['payload_path']:descriptors.append({'path':e['payload_path'],'bytes':e['bytes'],'sha256':e['sha256']})
        for f in descriptors:
            if _metadata(payload/f['path'],backend.budgets['max_artifact_bytes'])!={k:f[k] for k in ('bytes','sha256')}:raise SafeError('verification-failed')
        for wt in spec['worktrees']:
            for e in wt['final_entries']:
                if e['kind']!='file':continue
                with os.fdopen(os.open(payload/e['payload_path'],os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:header=stream.read(128)
                if header.startswith(b'SQLite format 3\x00'):raise SafeError('unknown-database')
                if header.startswith(b'version https://git-lfs.github.com/spec/v1'):raise SafeError('unsupported-git-state')
    for spec in specs:
        work=spec['worktrees'];first=work[0];main=staging/first['location']['root_id']/first['location']['path'];main.parent.mkdir(mode=0o700,parents=True,exist_ok=True);bundle=payload/spec['bundle']['path']
        backend.verify_bundle(bundle,spec['worktrees'])
        backend._command(['clone','--no-checkout','--no-local','--template=','--',str(bundle),str(main)],cwd=staging,file_protocol=True)
        # Drop every clone-invented ref/origin/upstream before exact reconstruction.
        for r in backend._refs(main):backend._command(['update-ref','--no-deref','-d',r['name']],cwd=main)
        config=main/'.git/config';config.write_text('[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n');config.chmod(0o600)
        for r in spec['refs']:
            if r['symbolic_target'] is None:backend._command(['update-ref',r['name'],r['oid']],cwd=main)
        for r in spec['refs']:
            if r['symbolic_target'] is not None:backend._command(['symbolic-ref',r['name'],r['symbolic_target']],cwd=main)
        for c in spec['config']:
            for v in c['values']:backend._command(['config','--local','--add',c['key'],v],cwd=main)
        locations=[];observed_start=backend.execution.clock()
        for index,wt in enumerate(work):
            target=staging/wt['location']['root_id']/wt['location']['path'];target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            if index:
                args=['worktree','add','--detach',str(target),wt['head']]
                backend._command(args,cwd=main)
            if wt['branch']:
                _ref(wt['branch']);backend._command(['symbolic-ref','HEAD',wt['branch']],cwd=target);backend._command(['reset','--hard',wt['head']],cwd=target)
            else:backend._command(['checkout','--detach','--force',wt['head']],cwd=target)
            for domain,flags in [('index_patch',['--index']),('worktree_patch',[])]:
                patch=payload/wt[domain]['path']
                if patch.stat().st_size:
                    backend._command(['apply','--check','--binary',*flags,str(patch)],cwd=target);backend._command(['apply','--binary',*flags,str(patch)],cwd=target)
            for e in wt['final_entries']:
                p=staging/e['key']['root_id']/e['key']['path']
                if e['kind']=='directory':p.mkdir(mode=0o700,parents=True,exist_ok=True);continue
                p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                # Tracked bytes are verified rather than overwritten. Only absent
                # untracked files are populated from their authenticated payload.
                if not p.exists():
                    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                    with os.fdopen(fd,'wb') as out,os.fdopen(os.open(payload/e['payload_path'],os.O_RDONLY|os.O_NOFOLLOW),'rb') as src:
                        for block in iter(lambda:src.read(65536),b''):out.write(block)
                        out.flush();os.fsync(out.fileno())
                if _metadata(p,backend.budgets['max_artifact_bytes'])!={'bytes':e['bytes'],'sha256':e['sha256']}:raise SafeError('verification-failed')
                p.chmod(e['mode'])
            for k in wt['tombstones']:
                if (staging/k['root_id']/k['path']).exists():raise SafeError('verification-failed')
            head,branch,state=backend._state(target)
            if (head,branch)!=(wt['head'],wt['branch']):raise SafeError('verification-failed')
            for domain,data in state.items():
                if data!=(payload/wt[domain]['path']).read_bytes():raise SafeError('verification-failed')
            backend._admin(target,main/'.git' if index else None)
            locations.append({'worktree_id':wt['worktree_id'],'location':wt['location'],'head':head,'branch':branch,**{k+'_sha256':hashlib.sha256(v).hexdigest() for k,v in state.items()},'final_entries_digest':digest(wt['final_entries']),'tombstones_digest':digest(wt['tombstones']),'observed':{'start':observed_start,'end':backend.execution.clock()}})
        if backend._refs(main)!=spec['refs']:raise SafeError('git-ref-mismatch')
        if backend._config(main/'.git',main/'.git')!=spec['config']:raise SafeError('git-config-mismatch')
        results.append({'repository_id':spec['repository_id'],'config_digest':digest(spec['config']),'refs_digest':digest(spec['refs']),'worktrees':locations})
    result={'schema':'trasporto-git-readback-v1','repositories':results,'activation_allowed':False,'writers_started':[]};validate('GitReceipt',result);return result


def _publication_roots(specs,base,root_paths):
    selected={wt['location']['root_id'] for spec in specs for wt in spec['worktrees']}
    if root_paths is None:return {rid:base/rid for rid in selected}
    if type(root_paths) is not dict or set(root_paths)!=selected:raise SafeError('coverage-conflict')
    roots={rid:safe_path(path) for rid,path in root_paths.items()};seen=[]
    for path in roots.values():
        if path==path.parent or any(overlaps(path,p) for p in seen):raise SafeError('path-unsafe')
        seen.append(path)
    return roots

def prepare_git_publication(specs, *, staging, destination, backend, root_paths=None, destination_root_paths=None, source_root_paths=None):
    """Generate exact future pointers in owned copies; defaults preserve S05 layout.

    Optional physical mappings are constructor/policy selected, exact-cover the
    selected Git root IDs, and never select commands or execution permissions.
    """
    staging=safe_path(staging);destination=safe_path(destination)
    roots=_publication_roots(specs,staging,root_paths);future=_publication_roots(specs,destination,destination_root_paths);source=_publication_roots(specs,staging,source_root_paths) if source_root_paths is not None else None
    for spec in specs:
        first=spec['worktrees'][0];main=roots[first['location']['root_id']]/first['location']['path'];common=main/'.git';future_common=future[first['location']['root_id']]/first['location']['path']/'.git'
        for wt in spec['worktrees'][1:]:
            if time.monotonic()>=backend.deadline:raise SafeError('budget-exceeded')
            current=roots[wt['location']['root_id']]/wt['location']['path'];pointer=current/'.git'
            if source is None:_,admin=backend._admin(current,common)
            else:
                source_common=source[first['location']['root_id']]/first['location']['path']/'.git';source_current=source[wt['location']['root_id']]/wt['location']['path'];_,source_admin=backend._admin(source_current,source_common);admin=common/source_admin.relative_to(source_common)
                if pointer.read_bytes()!=(source_current/'.git').read_bytes() or (admin/'gitdir').read_bytes()!=(source_admin/'gitdir').read_bytes():raise SafeError('source-drift')
                for generated in (pointer,admin/'gitdir'):
                    info=generated.lstat()
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or info.st_size>4096:raise SafeError('path-unsafe')
            back=admin/'gitdir';future_current=future[wt['location']['root_id']]/wt['location']['path'];future_admin=future_common/admin.relative_to(common)
            for path,data in [(pointer,'gitdir: '+os.path.relpath(future_admin,future_current)+'\n'),(back,str(future_current/'.git')+'\n')]:
                if time.monotonic()>=backend.deadline:raise SafeError('budget-exceeded')
                fd=os.open(path,os.O_WRONLY|os.O_TRUNC|os.O_NOFOLLOW)
                with os.fdopen(fd,'w') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
            from .quarantine import _directory_sync
            _directory_sync(admin);_directory_sync(current)
            if time.monotonic()>=backend.deadline:raise SafeError('budget-exceeded')

def verify_git_publication(specs, *, destination, backend, root_paths=None):
    destination=safe_path(destination);roots=_publication_roots(specs,destination,root_paths)
    for spec in specs:
        first=spec['worktrees'][0];main=roots[first['location']['root_id']]/first['location']['path']
        if backend._refs(main)!=spec['refs']:raise SafeError('verification-failed')
        expected=[]
        for index,wt in enumerate(spec['worktrees']):
            current=roots[wt['location']['root_id']]/wt['location']['path'];backend._admin(current,main/'.git' if index else None);head,branch,state=backend._state(current)
            if (head,branch)!=(wt['head'],wt['branch']):raise SafeError('verification-failed')
            for k,value in state.items():
                if hashlib.sha256(value).hexdigest()!=wt[k]['sha256']:raise SafeError('verification-failed')
            expected.append(str(current).encode('utf-8'))
        listed=backend._command(['worktree','list','--porcelain','-z'],cwd=main)
        actual=[v[len(b'worktree '):] for v in listed.split(b'\x00') if v.startswith(b'worktree ')]
        if sorted(actual)!=sorted(expected) or b'prunable' in listed:raise SafeError('verification-failed')
    return True
