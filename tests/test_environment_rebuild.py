"""Inert plans: no shell execution, selected path proof joins and escaping."""
import copy,subprocess,tempfile,unittest
from pathlib import Path
from trasporto import environment as e
from trasporto.integrity import SafeError,digest
from s06_fixtures import relocation_fixture,environment_fixture
class Rebuild(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.f=relocation_fixture(Path(self.tmp.name));self.x=environment_fixture(self.f)
 def call(self):
  return e.plan_environment_rebuild(e.compare_environment(self.x.source,self.x.target,policy=self.x.policy),machine_profile=self.f.machine_profile,policy=self.x.policy)
 def normal(self):
  try:return self.call()
  except SafeError as exc:self.fail('valid inert selected rebuild plan unavailable: '+str(exc))
 def test_intel_to_arm_native_rebuild_no_source_binary_copy(self):
  p=self.normal();self.assertFalse(p['executable']);self.assertFalse(p['activation']);self.assertEqual(p['writers_started'],[])
  natives=[a for a in p['actions'] if a['kind']=='native-rebuild'];self.assertEqual({a['resource_id'] for a in natives},{r['resource_id'] for r in self.x.target['resources']});self.assertTrue(all(a['desired_architecture']=='arm64' and a['lock_digests'] for a in natives));self.assertNotIn('copy-source-binary',str(p))
 def test_fixed_action_order_and_dependency_dag(self):
  p=self.normal();done=set();kinds=[]
  for a in p['actions']:
   self.assertTrue(set(a['depends_on'])<=done);self.assertNotIn(a['action_id'],done);done.add(a['action_id']);kinds.append(a['kind']);self.assertNotIn('argv',a)
  self.assertLess(kinds.index('preserve-reviewed-config'),kinds.index('verify-shell-registration'));self.assertLess(kinds.index('verify-shell-registration'),kinds.index('plan-align-account-shell'));self.assertLess(kinds.index('native-rebuild'),kinds.index('render-target-wrapper'));self.assertLess(kinds.index('render-target-wrapper'),kinds.index('verify-contexts'))
 def test_selected_plugins_functions_editor_all_resources_planned(self):
  p=self.normal();self.assertEqual({a['resource_id'] for a in p['actions'] if a['kind']=='native-rebuild'},{r['resource_id'] for r in self.x.selection['resources']})
 def test_target_wrapper_paths_no_source_home_literal(self):
  p=self.normal();s=self.f.machine_profile['wrapper_selection'];self.assertEqual({x['shell'] for x in p['wrappers']},{'fish','zsh'})
  for w in p['wrappers']:
   self.assertNotIn(s['source_home'],w['content']);self.assertEqual(w['sha256'],__import__('hashlib').sha256(w['content'].encode()).hexdigest());self.assertIn('HOME',w['content']);self.assertIn('command',w['content'])
 def test_wrapper_selection_missing_extra_unknown_refused(self):
  for mutate in [lambda s:s.pop('target_home'),lambda s:s.update(extra='/x'),lambda s:s.update(target_node='/unselected/node')]:
   original=copy.deepcopy(self.f.machine_profile);mutate(self.f.machine_profile.setdefault('wrapper_selection',{}))
   with self.subTest(mutate=mutate),self.assertRaises(SafeError):self.call()
   self.f.machine_profile=original
 def test_source_target_home_alias_refused(self):
  s=self.f.machine_profile.setdefault('wrapper_selection',{});s['source_home']=s.get('target_home','/same')
  with self.assertRaises(SafeError):self.call()
 def test_newline_nul_cr_injection_refused(self):
  for suffix in ['\ncommand id','\x00bad','\rcommand id']:
   original=copy.deepcopy(self.f.machine_profile);s=self.f.machine_profile.setdefault('wrapper_selection',{});s['target_home']=s.get('target_home','/target')+suffix
   with self.subTest(suffix=suffix),self.assertRaises(SafeError):self.call()
   self.f.machine_profile=original
 def test_comparison_raw_policy_drift_refused(self):
  c=e.compare_environment(self.x.source,self.x.target,policy=self.x.policy);self.x.policy['toolset_digest']='0'*64
  with self.assertRaises(SafeError):e.plan_environment_rebuild(c,machine_profile=self.f.machine_profile,policy=self.x.policy)
 def test_target_context_root_policy_drift_refused(self):
  self.f.machine_profile.setdefault('wrapper_selection',{})['target_home']='/other-target'
  with self.assertRaises(SafeError):self.call()
 def test_shell_escaping_space_quote_unicode_zsh_syntax_only(self):
  self.assertTrue(hasattr(e,'_render_wrappers'),'fixed inert renderer unavailable')
  values={'source_home':'/old/home','target_home':"/fixture/家 O'Neil",'target_node':"/tools/雪 node's/bin/node",'target_entry':"/apps/O'Neil/openclaw.mjs"};rows=e._render_wrappers(values)
  for row in rows:
   self.assertNotIn('/old/home',row['content']);self.assertNotIn('eval ',row['content'])
   if row['shell']=='zsh':
    path=Path(self.tmp.name)/'wrapper.zsh';path.write_text(row['content']);r=subprocess.run(['/bin/zsh','-f','-n',str(path)],capture_output=True);self.assertEqual(r.returncode,0,r.stderr)
 def test_blocked_comparison_never_silent_ready_plan(self):
  self.x.target['resources'][0]['status']='absent';self.x.policy['target_lock_digest']=digest(self.x.target)
  with self.assertRaises(SafeError):self.call()
