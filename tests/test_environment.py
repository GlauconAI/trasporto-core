import copy,tempfile,unittest
from pathlib import Path
from trasporto import environment as e
from trasporto.integrity import SafeError,digest
from s06_fixtures import relocation_fixture,environment_fixture
class Environment(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.f=relocation_fixture(Path(self.tmp.name));self.x=environment_fixture(self.f)
 def call(self):return e.compare_environment(self.x.source,self.x.target,policy=self.x.policy)
 def bind(self):self.x.policy.update(source_lock_digest=digest(self.x.source),target_lock_digest=digest(self.x.target))
 def test_selected_inventory_exact_set_and_cross_arch_independent_digest(self):
  v=self.call();self.assertTrue(v['compatible']);self.assertFalse(v['operational_ready']);self.assertEqual(v['blockers'],[])
 def test_unknown_source_release_refuse(self):
  self.x.source['resources'][0]['version']=None;self.bind();self.assertFalse(self.call()['compatible'])
 def test_target_newer_blocks_no_downgrade(self):
  self.x.target['resources'][1]['version']='2026.11.1';self.bind();self.assertFalse(self.call()['compatible'])
 def test_target_older_needs_exact_source(self):
  self.x.target['resources'][1]['version']='2026.10.5';self.bind();self.assertFalse(self.call()['compatible'])
 def test_same_version_wrong_tool_hash_refuse(self):
  self.x.target['resources'][0]['resolution_chain'][-1]['sha256']='0'*64;self.bind();self.assertFalse(self.call()['compatible'])
 def test_fish_zsh_agent_gateway_contexts_distinct(self):
  for c in e.CONTEXTS:
   x=copy.deepcopy(self.x.target);self.x.target['resources'][0]['context_results']=[v for v in x['resources'][0]['context_results'] if v['context']!=c];self.bind()
   with self.subTest(context=c),self.assertRaises(SafeError):self.call()
   self.x.target=x
 def test_plugin_skill_source_revision_build_lock(self):
  self.x.target['resources'][2]['source_revision']=None;self.bind();self.assertFalse(self.call()['compatible'])
 def test_node_engines_and_builtin_sqlite_not_version_only(self):
  row=self.x.target['resources'][0];row['capability_evidence']=[v for v in row['capability_evidence'] if next(p for p in self.x.proofs if digest(p)==v['sha256'])['kind']!='node-capability'];self.bind();self.assertFalse(self.call()['compatible'])
 def test_account_shell_and_terminal_override_separate(self):
  self.x.target['shell']['terminal_override_kind']='custom-command';self.bind();self.assertFalse(self.call()['compatible'])
 def test_compatible_requires_independent_exact_evidence(self):
  self.x.policy['version_policies'][2]['mode']='verified-compatible';self.x.policy['version_policies'][2]['compatibility_evidence_digest']='0'*64;self.assertFalse(self.call()['compatible'])
 def test_selected_inventory_missing_extra_refuse(self):
  self.x.target['resources'].pop();self.bind()
  with self.assertRaises(SafeError):self.call()
 def test_required_absent_not_on_path_failed_untrusted_unreachable(self):
  for status in ['absent','not-on-path','probe-failed','untrusted-source','unreachable']:
   self.x.target['resources'][0]['status']=status;self.bind();self.assertFalse(self.call()['compatible'])
 def test_evidence_scope_historical_cannot_upgrade_fixture(self):
  self.x.target['evidence_scope']='historical';self.bind();self.assertFalse(self.call()['compatible'])
 def test_capture_uses_fixed_operator_probe_only(self):
  self.assertTrue(hasattr(e,'EnvironmentProbe'),'fixed environment probe not implemented');probe=e.EnvironmentProbe(reader=lambda selection:self.x.target,selected_raw_digests=[digest(self.x.target)],capture_context=self.f.context,capture_policy=self.f.capture_policy,host_identity_digest=self.x.target['host_identity_digest'],scope='fixture')
  result=e.capture_environment(self.x.selection,probe=probe,binding=self.f.machine_profile['binding_refs'],policy=self.x.policy);self.assertEqual(result,self.x.target);self.assertEqual(probe.calls,1)
 def test_json_cannot_choose_probe_or_command(self):
  with self.assertRaises(SafeError):e.capture_environment(self.x.selection,probe={'command':['id']},binding=self.f.machine_profile['binding_refs'],policy=self.x.policy)
 def test_credential_presence_does_not_close_reauth(self):
  req={'resource_id':'account','required':True,'reauth_subject_digest':digest('account')}
  self.x.selection['credential_requirements'].append(req)
  for lock in [self.x.source,self.x.target]:lock['credentials'].append({'resource_id':'account','present':True,'owner':0,'mode':0o600,'stat_identity_digest':digest('stat'),'observed_at':lock['observed_at']})
  self.bind();v=self.call();self.assertIn('reauthorization-required',v['blockers'])
 def test_exact_external_vector_not_dangling_count(self):
  self.x.selection['required_external_roots'].append('external')
  for lock in [self.x.source,self.x.target]:
   physical=copy.deepcopy(self.f.machine_profile['final_roots'][0]);physical['root_id']='external';lock['external_roots'].append({'root_id':'external','physical_root':physical,'available':True,'link_vector_digest':digest('same count different target'),'evidence_digest':'0'*64})
  self.bind();self.assertIn('external-proof-required',self.call()['blockers'])
 def test_unknown_evidence_digest_cannot_close(self):
  self.x.target['resources'][0]['context_results'][0]['evidence_digest']='0'*64;self.bind();self.assertIn('context-proof-required',self.call()['blockers'])
 def test_wrong_packet_evidence_cannot_close(self):
  self.x.target['binding_refs']=copy.deepcopy(self.x.target['binding_refs']);self.x.target['binding_refs']['packet_digest']='0'*64;self.bind()
  with self.assertRaises(SafeError):self.call()
 def test_capture_rejects_self_selected_raw_lock(self):
  probe=e.EnvironmentProbe(reader=lambda selection:self.x.target,selected_raw_digests=['0'*64],capture_context=self.f.context,capture_policy=self.f.capture_policy,host_identity_digest=self.x.target['host_identity_digest'],scope='fixture')
  with self.assertRaises(SafeError):e.capture_environment(self.x.selection,probe=probe,binding=self.f.machine_profile['binding_refs'],policy=self.x.policy)
 def test_capture_currentness_unknown_never_reports_environment_pass(self):
  probe=e.EnvironmentProbe(reader=lambda selection:self.x.target,selected_raw_digests=[digest(self.x.target)],capture_context=self.f.context,capture_policy=self.f.capture_policy,host_identity_digest=self.x.target['host_identity_digest'],scope='fixture');self.f.context.freeze_observer=lambda *a:(_ for _ in ()).throw(SafeError('unknown-current'))
  with self.assertRaises(SafeError):e.capture_environment(self.x.selection,probe=probe,binding=self.f.machine_profile['binding_refs'],policy=self.x.policy)
 def test_node_engine_range_exact_capability_and_no_system_sqlite_substitute(self):
  self.assertTrue(e._engines('26.12.1','^22.16.0 || ^24.0.0 || >=26.0.0'));self.assertFalse(e._engines('20.0.0','>=22.16.0'));self.assertFalse(e._engines('26.12.1','unknown'))
 def test_expired_proof_and_wrong_architecture_block(self):
  for p in self.x.proofs:p['architecture']='unknown'
  self.x.policy['accepted_evidence_digests']=[digest(p) for p in self.x.proofs]
  self.bind();self.assertFalse(self.call()['compatible'])
 def test_default_exact_source_revision_and_lock_drift_block(self):
  row=self.x.target['resources'][2];row['source_revision']='unreviewed-revision';self.bind();self.assertFalse(self.call()['compatible'])
 def test_shell_plugin_revision_and_reviewed_function_drift_block(self):
  for field in ('functions_digest','aliases_digest','completions_digest','reviewed_config_digest'):
   original=copy.deepcopy(self.x.target);self.x.target['shell']['fish'][field]=digest('unreviewed');self.bind();self.assertFalse(self.call()['compatible']);self.x.target=original
  self.x.target['shell']['fish']['plugin_sources'][0]['revision']='unreviewed';self.bind();self.assertFalse(self.call()['compatible'])
 def test_engine_zero_major_caret_upper_bound(self):
  self.assertFalse(e._engines('0.3.0','^0.2.0'));self.assertFalse(e._engines('0.0.2','^0.0.1'));self.assertTrue(e._engines('0.2.9','^0.2.0'))
