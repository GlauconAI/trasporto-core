"""Pinned genuine source capture -> native age -> restore -> actual S06 roots."""
import copy,hashlib,json,os,sqlite3,struct,tempfile,unittest,subprocess
from pathlib import Path
from contextlib import closing
from trasporto.integrity import digest,exclusive_json
REQUIRED=('TRASPORTO_TEST_OPENCLAW','TRASPORTO_TEST_NODE','TRASPORTO_TEST_S06_ROOT','TRASPORTO_TEST_GIT','TRASPORTO_TEST_AGE','TRASPORTO_TEST_AGE_KEYGEN','TRASPORTO_TEST_RESTORE_RELEASE')

def independent_database(path):
 def typed(v):
  if v is None:return ['null']
  if type(v) is int:return ['integer',str(v)]
  if type(v) is float:return ['real',struct.pack('>d',v).hex()]
  if type(v) is str:return ['text',v.encode().hex()]
  if type(v) is bytes:return ['blob',v.hex()]
  raise AssertionError(type(v))
 with closing(sqlite3.connect(Path(path).as_uri()+'?mode=ro',uri=True)) as db:
  assert db.execute('PRAGMA integrity_check').fetchall()==[('ok',)];assert db.execute('PRAGMA foreign_key_check').fetchall()==[];schema=db.execute('SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name,tbl_name,sql').fetchall();tables={}
  for (name,) in db.execute("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name"):
   tables[name]=sorted([list(map(typed,row)) for row in db.execute('SELECT * FROM "'+name.replace('"','""')+'"')],key=repr)
  return {'schema':schema,'tables':tables,'user_version':db.execute('PRAGMA user_version').fetchone()[0]}

@unittest.skipUnless(all(os.environ.get(k) for k in REQUIRED),'requires explicitly pinned generated native S06 tools/parent')
class NativeMaterialization(unittest.TestCase):
 def test_public_native_full_chain_actual_final_roots(self):
  from s06_native_fixtures import native_materialization_fixture
  from s06_fixtures import materialization_controls,materialization_backend
  from trasporto import materialize
  from trasporto.transport import _metadata
  from unittest.mock import patch
  import traceback,time
  root=Path(tempfile.mkdtemp(prefix='s6-',dir=os.environ['TRASPORTO_TEST_S06_ROOT'])).resolve();root.chmod(0o700);release=os.environ['TRASPORTO_TEST_RESTORE_RELEASE'];print('S06_NATIVE_ROOT '+str(root),flush=True);f=native_materialization_fixture(self,root,release);before=f.store.read_current()['head'];c=materialization_controls(f);b=materialization_backend(f,c);print('S06_PHASE actual-multiroot-materialization',flush=True);
  real_verify=materialize._verify_final_root
  def diagnostic_reader(backend,row,snapshot):
   try:return real_verify(backend,row,snapshot)
   except BaseException:
    from trasporto.relocation import _tree_snapshot
    actual=_tree_snapshot(Path(row['final_root']['path']),backend.budgets,time.monotonic()+10)
    exclusive_json(root/'s06-final-reader-failure.json',{'traceback':traceback.format_exc(),'root':row,'expected_entries':snapshot['entries'],'actual_entries':actual['entries'],'calls':backend.calls,'remaining_seconds':backend.deadline-time.monotonic()});raise
  with patch.object(materialize,'_verify_final_root',side_effect=diagnostic_reader):receipt=materialize.materialize_runtime(c.plan,trusted_plan_digest=digest(c.plan),evidence=c.evidence,authorization=c.grant,backend=b)
  self.assertEqual(receipt['status'],'formal-runtime-materialized');self.assertFalse(receipt['activation_allowed']);self.assertEqual(receipt['writers_started'],[]);self.assertEqual(f.store.read_current()['head'],before);self.assertEqual(_metadata(f.native['key'],4096),f.native['keyhash']);roots={r['root_id']:Path(r['final_root']['path']) for r in f.publications};self.assertEqual(set(roots),{'state','workspace','links'});original=root/'restored';proofs=[]
  for db in f.restore_plan['inputs']['inventory']['databases']:
   entry=next(e for e in f.restore_plan['inputs']['manifest']['native_generation']['document']['entries'] if e['database_id']==db['database_id']);raw=Path(f.capture_policy['output_root'])/entry['artifact']['path'];expected=independent_database(raw);actual=independent_database(roots[db['key']['root_id']]/db['key']['path'])
   if db['database_type']=='quarantine-schema2':self.assertTrue(any(row[0]==['text','/same/colliding/path'.encode().hex()] for row in expected['tables']['agent_integrity_verifications']));expected['tables']['agent_integrity_verifications']=[];self.assertEqual(expected['tables']['quarantined_databases'],[])
   self.assertEqual(actual,expected,db['database_id']);proofs.append({'database_id':db['database_id'],'all_typed_rows_schema_integrity_fk':True,'digest':digest(actual)})
  old=json.loads((original/'state/openclaw.json').read_text());new=json.loads((roots['state']/'openclaw.json').read_text());old['agents']['defaults']['workspace']=str(roots['workspace']);self.assertEqual(old,new)
  for rid,rel in [('state','history/Memory.md'),('state','historical-receipt.json'),('workspace','sessions/session.json'),('workspace','outside-sentinel.txt')]:self.assertEqual((roots[rid]/rel).read_bytes(),(original/rid/rel).read_bytes());self.assertEqual((roots[rid]/rel).stat().st_mode&0o777,(original/rid/rel).stat().st_mode&0o777)
  self.assertEqual(list((roots['state']/'history/empty').iterdir()),[]);self.assertEqual((roots['state']/'history/empty').stat().st_mode&0o777,0o750);self.assertEqual(os.readlink(roots['links']/'refs/relative'),'.');self.assertEqual(os.readlink(roots['links']/'refs/absolute'),str(f.native['outside']));self.assertEqual(f.native['outside'].read_bytes(),b'external content never bulk copied')
  git=os.environ['TRASPORTO_TEST_GIT'];env=dict(os.environ,GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null',GIT_TERMINAL_PROMPT='0',GIT_OPTIONAL_LOCKS='0')
  def run(path,*args):
   observed=subprocess.run([git,'-c','diff.autoRefreshIndex=false','-C',str(path),*args],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30)
   if args[0]!='symbolic-ref':self.assertEqual(observed.returncode,0,observed.stdout)
   else:self.assertIn(observed.returncode,(0,1))
   return observed.returncode,observed.stdout
  for name in ('repo','linked'):
   src=original/'workspace'/name;dst=roots['workspace']/name
   for args in [('rev-parse','HEAD'),('symbolic-ref','--quiet','HEAD'),('show-ref',),('ls-files','--stage','-z'),('status','--porcelain=v1','-z','--untracked-files=all'),('diff','--binary','--no-ext-diff'),('diff','--cached','--binary','--no-ext-diff')]:self.assertEqual(run(src,*args),run(dst,*args),(name,args))
  worktrees=run(roots['workspace']/'repo','worktree','list','--porcelain')[1].decode();self.assertIn(str(roots['workspace']/'repo'),worktrees);self.assertIn(str(roots['workspace']/'linked'),worktrees);self.assertNotIn(str(original),worktrees);self.assertNotIn('prunable',worktrees)
  # Independent full no-follow byte/mode/empty-directory/link vector, including
  # generated Git index bytes. Only the two planned admin pointers may differ.
  def vector(base):
   import stat
   out=[]
   def walk(path,rel):
    st=path.lstat();row={'path':rel,'mode':stat.S_IMODE(st.st_mode)}
    if stat.S_ISDIR(st.st_mode):
     row.update(kind='directory',bytes=0,sha256=None,link_target=None);out.append(row)
     for name in sorted(os.listdir(path)):walk(path/name,name if not rel else rel+'/'+name)
    elif stat.S_ISLNK(st.st_mode):
     target=os.readlink(path);row.update(kind='symlink',bytes=len(target.encode()),sha256=hashlib.sha256(target.encode()).hexdigest(),link_target=target);out.append(row)
    else:
     self.assertTrue(stat.S_ISREG(st.st_mode));self.assertEqual(st.st_nlink,1);h=hashlib.sha256()
     with path.open('rb') as file:
      for chunk in iter(lambda:file.read(65536),b''):h.update(chunk)
     row.update(kind='file',bytes=st.st_size,sha256=h.hexdigest(),link_target=None);out.append(row)
   walk(base,'');return out
  expected={rid:vector(f.output/rid) for rid in roots}
  for spec in f.restore_plan['inputs']['manifest']['git_specs']:
   first=spec['worktrees'][0]['location'];old_common=original/first['root_id']/first['path']/'.git';new_common=roots[first['root_id']]/first['path']/'.git'
   for wt in spec['worktrees'][1:]:
    loc=wt['location'];old=original/loc['root_id']/loc['path'];new=roots[loc['root_id']]/loc['path'];text=(old/'.git').read_text();self.assertTrue(text.startswith('gitdir: '));admin=Path(os.path.normpath(str(old/text[8:].strip())));tail=admin.relative_to(old_common);future_admin=new_common/tail
    changes=[(loc['root_id'],loc['path']+'/.git',('gitdir: '+os.path.relpath(future_admin,new)+'\n').encode()),(first['root_id'],(Path(first['path'])/'.git'/tail/'gitdir').as_posix(),(str(new/'.git')+'\n').encode())]
    for rid,rel,data in changes:
     e=next(e for e in expected[rid] if e['path']==rel);e.update(bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
  for rid,path in roots.items():
   actual=vector(path);self.assertEqual(actual,expected[rid],rid);proof=next(p for p in b.proofs if p['environment']['path']==str(path));self.assertEqual(actual,proof['full_entries'])
  from s06_fixtures import selected_external_observations
  fresh_external=selected_external_observations(f);self.assertEqual(fresh_external,b.external_targets)
  for proof in b.proofs:self.assertEqual(proof['external_targets'],fresh_external)
  fresh_links=[v for proof in b.proofs for v in proof['link_vector']];self.assertEqual(sorted(fresh_links,key=lambda x:(x['key']['root_id'],x['key']['path'])),sorted(f.restore_plan['inputs']['policy']['external_links'],key=lambda x:(x['key']['root_id'],x['key']['path'])))
  self.assertEqual(len(b.proofs),3)
  for p in b.proofs:self.assertNotEqual(p['actual_root_identity'],f.relocation_receipt['actual_staging_identity_digest'])
  exclusive_json(root/'s06-native-receipt.json',{'release':release,'receipt':receipt,'independent_database_checks':proofs,'independent_git_full_refs_index_diffs_actual_topology':True,'independent_all_root_file_bytes_modes_emptydirs_links':True,'independent_selected_external_content_identity_and_link_vectors':fresh_external,'inert_rebuild_plan':f.rebuild_plan,'source_head_unchanged':True,'four_contexts':'independent inert fixture selection; no shell/login/service execution','scope':'generated-fixture-unready','activation_allowed':False,'writers_started':[]});print('S06_NATIVE_RECEIPT '+str(root/'s06-native-receipt.json'),flush=True)
