import copy
import unittest
from pathlib import Path
from unittest.mock import patch
from support import Fixture

class Commands(Fixture,unittest.TestCase):
    def command(self,action,**kw):
        from trasporto.openclaw import command_plan
        return command_plan(self.raw,action,executable='/opt/example/bin/openclaw',profile_name='migration-lab',**kw)
    def test_official_argv_env_only_and_no_execution(self):
        with patch('subprocess.run',side_effect=AssertionError('execution forbidden')),patch('os.system',side_effect=AssertionError('shell forbidden')):
            p=self.command('backup-create',archive=self.root/'staging'/'backup.tar')
        self.assertTrue(p['plan_only']);self.assertFalse(p['executed'])
        self.assertEqual(p['argv'],['/opt/example/bin/openclaw','--profile','migration-lab','backup','create','--output',str(self.root/'staging'/'backup.tar'),'--verify','--json'])
        self.assertEqual(p['env']['OPENCLAW_STATE_DIR'],self.raw['source']['state_root'])
        self.assertEqual(p['env']['OPENCLAW_CONFIG_PATH'],str(Path(self.raw['source']['state_root'])/'openclaw.json'))
        self.assertEqual(self.command('backup-verify',archive=self.root/'fixture.tar')['argv'][-4:],['backup','verify',str(self.root/'fixture.tar'),'--json'])
    def test_restore_is_staging_only_and_gateway_install_warns_start(self):
        p=self.command('backup-restore',archive=self.root/'fixture.tar',restore_target=self.root/'staging'/'new')
        self.assertEqual(p['argv'][-4:], [str(self.root/'fixture.tar'),'--target',str(self.root/'staging'/'new'),'--json'])
        with self.assertRaises(ValueError):self.command('backup-restore',archive=self.root/'fixture.tar',restore_target=Path(self.raw['target']['state_root']))
        install=self.command('gateway-install',wrapper='/opt/example/wrapper',runtime_path='/opt/example/node',port=19333)
        self.assertIn('starts',install['warning'].lower())
        self.assertEqual(install['argv'][-6:],['--wrapper','/opt/example/wrapper','--port','19333','--runtime-path','/opt/example/node'])
    def test_unknown_versions_actions_implicit_profile_and_live_outputs_rejected(self):
        from trasporto.openclaw import command_plan
        bad=copy.deepcopy(self.raw);bad['source']['openclaw_version']='2027.1.1'
        with self.assertRaises(ValueError):command_plan(bad,'gateway-status',executable='/opt/example/openclaw',profile_name='lab')
        for action,kw in [('unknown',{}),('gateway-install',{}),('backup-create',{'archive':Path(self.raw['source']['state_root'])/'backup.tar'})]:
            with self.assertRaises(ValueError):self.command(action,**kw)
        with self.assertRaises(ValueError):command_plan(self.raw,'gateway-status',executable='openclaw',profile_name='')
        for action in ('gateway-stop','gateway-start','gateway-status'):
            self.assertTrue(self.command(action)['plan_only'])
    def test_official_output_paths_reject_physical_live_aliases(self):
        live=Path(self.raw['source']['state_root'])
        for output in (Path('/'+str(live))/'backup.tar',live.with_name('SOURCE-STATE')/'backup.tar'):
            with self.subTest(output=output),self.assertRaises(ValueError):self.command('backup-create',archive=output)
        self.raw['staging_root']=str(self.root/'Staging')
        staging=self.root/'Staging';staging.mkdir()
        alias=self.root/'staging'
        if alias.exists() and alias.samefile(staging):
            plan=self.command('backup-restore',archive=self.root/'fixture.tar',restore_target=alias/'new')
            self.assertTrue(plan['plan_only'])
        else:
            with self.assertRaises(ValueError):self.command('backup-restore',archive=self.root/'fixture.tar',restore_target=alias/'new')
    def test_restore_does_not_authorize_an_unproven_missing_staging_alias(self):
        self.raw['staging_root']=str(self.root/'MissingStage')
        with self.assertRaises(ValueError):self.command('backup-restore',archive=self.root/'fixture.tar',restore_target=self.root/'missingstage'/'child')
