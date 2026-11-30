import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from support import Fixture

SRC=Path(__file__).resolve().parents[1]/'src'
class CLI(Fixture,unittest.TestCase):
    def run_cli(self,*args):
        env=dict(os.environ,PYTHONPATH=str(SRC),HOME=str(self.root/'nonexistent-home'),PATH='')
        return subprocess.run([sys.executable,'-m','trasporto',*map(str,args)],cwd=self.root,env=env,text=True,capture_output=True)
    def test_version_help_and_safe_errors(self):
        result=self.run_cli('version','--json');self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(json.loads(result.stdout)['version'],'0.1.0a10')
        help=self.run_cli('--help');self.assertEqual(help.returncode,0);self.assertIn('synthetic',help.stdout.lower())
        result=self.run_cli('validate-profile','--profile',self.root/'not-found','--json')
        self.assertNotEqual(result.returncode,0);self.assertNotIn('Traceback',result.stderr);self.assertNotIn(str(self.root),result.stderr)
    def test_profile_plan_verify_and_argv_only_commands(self):
        p=self.root/'deployment.json';p.write_text(json.dumps(self.raw))
        result=self.run_cli('validate-profile','--profile',p,'--json');self.assertEqual(result.returncode,0,result.stderr)
        out=self.root/'operation';result=self.run_cli('plan','--profile',p,'--operation','op-1','--output',out,'--json')
        self.assertEqual(result.returncode,0,result.stderr);trusted=json.loads(result.stdout)['trusted_digest']
        good=self.run_cli('verify-plan','--plan',out/'plan.json','--trusted-digest',trusted,'--json')
        self.assertEqual(good.returncode,0,good.stderr)
        bad=self.run_cli('verify-plan','--plan',out/'plan.json','--trusted-digest','0'*64)
        self.assertNotEqual(bad.returncode,0);self.assertNotIn('Traceback',bad.stderr)
        result=self.run_cli('plan','--profile',p,'--operation','op-1','--output',out)
        self.assertNotEqual(result.returncode,0)
        commands=self.run_cli('commands','--profile',p,'--action','gateway-stop','--executable','/opt/example/openclaw','--openclaw-profile','migration-lab','--json')
        self.assertEqual(commands.returncode,0,commands.stderr);self.assertFalse(json.loads(commands.stdout)['executed'])
    def test_demo_is_offline_exact_and_varies_agent_count_unicode_spaces(self):
        for count in (1,2,10):
            result=self.run_cli('demo','--agents',count,'--output',self.root/f'fixture 空 {count}','--json')
            self.assertEqual(result.returncode,0,result.stderr)
            report=json.loads(result.stdout);self.assertEqual(report['agents'],count);self.assertTrue(report['byte_identity'])
            self.assertEqual(report['mode'],'synthetic-offline-only')
            self.assertEqual(set(report['unverified']),{'service','channel','multi-host','official-archive','encrypted-transport'})
        bad=self.run_cli('demo','--output',self.root/'fixture 空 1','--json');self.assertNotEqual(bad.returncode,0)
        self.assertFalse((self.root/'nonexistent-home').exists())

    def test_lab_requires_all_explicit_binaries_and_reports_safe_failure(self):
        result=self.run_cli('lab','--help')
        self.assertEqual(result.returncode,0)
        self.assertIn('generated',result.stdout.lower())
        for flags in ([],['--output',str(self.root/'lab')]):
            result=self.run_cli('lab',*flags,'--json')
            self.assertEqual(result.returncode,2);self.assertNotIn('Traceback',result.stderr)
        result=self.run_cli('lab','--output',self.root/'lab','--openclaw-executable',self.root/'missing',
                            '--age-executable',self.root/'missing-age','--age-keygen-executable',self.root/'missing-keygen','--json')
        self.assertEqual(result.returncode,2);self.assertNotIn(str(self.root),result.stderr)
        self.assertFalse((self.root/'lab').exists())

    def test_demo_closes_fixture_database_before_archive(self):
        import sqlite3
        from unittest.mock import patch
        from trasporto import cli,archive
        real_connect=sqlite3.connect;connections=[];create=archive.create_synthetic
        def connect(*args,**kwargs):
            connection=real_connect(*args,**kwargs);connections.append(connection)
            self.addCleanup(connection.close)
            return connection
        def create_closed(*args,**kwargs):
            self.assertEqual(len(connections),1)
            with self.assertRaises(sqlite3.ProgrammingError,msg='demo database remains open at archive creation'):
                connections[0].execute('SELECT 1')
            return create(*args,**kwargs)
        with patch.object(cli.sqlite3,'connect',side_effect=connect),patch.object(archive,'create_synthetic',side_effect=create_closed):
            result=cli.demo(self.root/'closed-demo',2)
        self.assertTrue(result['byte_identity'])

    def test_demo_fixture_creation_failure_closes_database(self):
        import sqlite3
        from unittest.mock import patch
        from trasporto import cli
        class FailedInsert(sqlite3.Connection):
            def executemany(self,*args,**kwargs):raise sqlite3.OperationalError('injected demo insert failure')
        real_connect=sqlite3.connect;connections=[]
        def connect(*args,**kwargs):
            connection=real_connect(*args,**kwargs,factory=FailedInsert);connections.append(connection)
            self.addCleanup(connection.close)
            return connection
        with patch.object(cli.sqlite3,'connect',side_effect=connect):
            with self.assertRaises(sqlite3.Error):cli.demo(self.root/'failed-demo',2)
        self.assertEqual(len(connections),1)
        with self.assertRaises(sqlite3.ProgrammingError):connections[0].execute('SELECT 1')

    def test_authority_demo_is_fixed_pure_readonly_and_cli_has_no_inputs(self):
        from trasporto import cli
        self.assertTrue(callable(getattr(cli,'authority_demo',None)),'pure authority_demo is missing')
        from unittest.mock import patch
        with patch('builtins.open',side_effect=AssertionError('file I/O')),patch('os.open',side_effect=AssertionError('file I/O')),patch('subprocess.run',side_effect=AssertionError('process')),patch('socket.socket',side_effect=AssertionError('network')),patch('time.time',side_effect=AssertionError('clock')):
            first=cli.authority_demo();second=cli.authority_demo()
        self.assertEqual(first,second);self.assertTrue(first['synthetic_only']);self.assertTrue(first['structurally_admissible'])
        for key in ('executed','runtime_observed','distributed_fence','production_authorization'):self.assertIs(first[key],False)
        self.assertIn('checkpoint-provenance',first['unverified']);self.assertLess(len(json.dumps(first)),4096)
        result=self.run_cli('authority-demo','--json');self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout),first)
        for flag in ('--registry','--permit','--execute','--output','--now'):
            result=self.run_cli('authority-demo',flag,'untrusted','--json');self.assertEqual(result.returncode,2)
        self.assertFalse((self.root/'nonexistent-home').exists())
    def test_authority_demo_calls_real_verifiers_not_a_prebaked_result(self):
        from trasporto import cli,authority
        self.assertTrue(callable(getattr(cli,'authority_demo',None)),'pure authority_demo is missing')
        from unittest.mock import patch
        for name in ('verify_document_digest','verify_registry','verify_successor','verify_permit','evaluate_launch'):
            real=getattr(authority,name)
            with patch.object(authority,name,wraps=real) as observed:
                cli.authority_demo();self.assertTrue(observed.called,name)

class CaptureProfileCLI(Fixture,unittest.TestCase):
    run_cli=CLI.run_cli
    def test_validate_capture_schema_and_legacy_command_safe_refusal(self):
        from capture_fixtures import inputs
        p,_,_,_=inputs(self.root);profile=self.root/'capture-profile.json';profile.write_text(json.dumps(p));result=self.run_cli('validate-profile','--profile',profile,'--json')
        self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(json.loads(result.stdout)['schema'],2)
        result=self.run_cli('commands','--profile',profile,'--action','gateway-status','--executable','/opt/example/openclaw','--openclaw-profile','generated','--json')
        self.assertNotEqual(result.returncode,0);self.assertNotIn('Traceback',result.stderr)
