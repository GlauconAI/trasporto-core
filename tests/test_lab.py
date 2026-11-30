import importlib.util
import json
import os
import sys
import unittest
from support import Fixture

class Lab(Fixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.openclaw=self.root/'fake-openclaw'
        self.openclaw.write_text('#!'+sys.executable+'\n'+'''import json,os,pathlib,sys,tarfile
args=sys.argv[1:]
root=pathlib.Path(os.environ['HOME']).parent
with open(root/'calls.jsonl','a') as log:log.write(json.dumps({'argv':args,'env':dict(os.environ)})+'\\n')
if args[-1:] == ['--version']:print('2026.10.5');sys.exit()
assert args[:2]==['--profile','trasporto-lab'];args=args[2:]
assert args[0]=='backup'
if args[1]=='create':
    out=pathlib.Path(args[args.index('--output')+1]);state=pathlib.Path(os.environ['OPENCLAW_STATE_DIR']);config=json.loads(pathlib.Path(os.environ['OPENCLAW_CONFIG_PATH']).read_text());workspace=pathlib.Path(config['agents']['defaults']['workspace'])
    assets=[{'kind':'state','sourcePath':str(state),'archivePath':'fixture/payload/state'},{'kind':'workspace','sourcePath':str(workspace),'archivePath':'fixture/payload/workspace'}]
    with tarfile.open(out,'w') as tar:
        for a in assets:tar.add(a['sourcePath'],arcname=a['archivePath'])
    print(json.dumps({'archivePath':str(out),'verified':True,'onlyConfig':False,'includeWorkspace':True,'assets':assets}))
elif args[1]=='verify':
    with tarfile.open(args[2]) as tar:assert tar.getmembers()
    print(json.dumps({'ok':True,'runtimeVersion':'2026.10.5','assetCount':2}))
elif args[1]=='restore':
    target=pathlib.Path(args[args.index('--target')+1]);target.mkdir()
    with tarfile.open(args[2]) as tar:tar.extractall(target,filter='data')
    print(json.dumps({'ok':True,'runtimeVersion':'2026.10.5','assetCount':2}))
else:sys.exit(22)
''');self.openclaw.chmod(0o700)
        self.age=self.root/'fake-age';self.age.write_text('#!'+sys.executable+'\n'+'''import os,pathlib,sys
assert 'PRIVATE_SENTINEL' not in os.environ and 'NODE_OPTIONS' not in os.environ
assert os.environ['OPENCLAW_STATE_DIR'].startswith(str(pathlib.Path(os.environ['HOME']).parent)+'/')
if sys.argv[1:]==['--version']:print('v1.3.2');sys.exit()
data=sys.stdin.buffer.read();sys.stdout.buffer.write(data[5:] if '-d' in sys.argv else b'FAKE:'+data)
''');self.age.chmod(0o700)
        self.keygen=self.root/'fake-keygen';self.keygen.write_text('#!'+sys.executable+'\n'+'''import os,pathlib,sys
assert 'PRIVATE_SENTINEL' not in os.environ and 'NODE_OPTIONS' not in os.environ
assert os.environ['OPENCLAW_CONFIG_PATH'].startswith(str(pathlib.Path(os.environ['HOME']).parent)+'/')
if sys.argv[1:]==['--version']:print('v1.3.2');sys.exit()
p=pathlib.Path(sys.argv[sys.argv.index('-o')+1]);p.write_text('# public key: age1'+'q'*58+'\\nAGE-SECRET-KEY-1'+'Q'*58+'\\n');p.chmod(0o600)
''');self.keygen.chmod(0o700)
    def run_lab(self,**kwargs):
        self.assertIsNotNone(importlib.util.find_spec('trasporto.lab'),'official lab is missing')
        from trasporto.lab import run_lab
        args=dict(openclaw_executable=self.openclaw,age_executable=self.age,age_keygen_executable=self.keygen);args.update(kwargs)
        return run_lab(self.root/'lab',**args)
    def test_generated_only_official_chain_and_every_child_isolation(self):
        report=self.run_lab()
        self.assertEqual(report['mode'],'single-host-isolated-lab-only');self.assertTrue(report['byte_identity']);self.assertTrue(report['sqlite_integrity'])
        self.assertEqual(report['sqlite_capture_mode'],'closed-fixture-opaque')
        self.assertEqual(set(report['fixture_classes']),{'generated-config','generated-workspace','closed-synthetic-sqlite'})
        self.assertEqual(set(report['unverified']),{'service','channel','multi-host','production-adoption','provider-session-semantics'})
        self.assertNotIn(str(self.root),json.dumps(report))
        calls=[json.loads(line) for line in (self.root/'lab'/'calls.jsonl').read_text().splitlines()]
        self.assertEqual(len(calls),5)
        for call in calls:
            e=call['env'];self.assertEqual(e['HOME'],str(self.root/'lab'/'home'))
            self.assertTrue(e['OPENCLAW_STATE_DIR'].startswith(str(self.root/'lab')+'/'))
            self.assertTrue(e['OPENCLAW_CONFIG_PATH'].startswith(str(self.root/'lab')+'/'))
            self.assertNotIn('PRIVATE_SENTINEL',e)
            self.assertFalse(any(x in call['argv'] for x in ('gateway','daemon','channel','cron','--url','--remote')))
        self.assertEqual((self.root/'lab').stat().st_mode&0o777,0o700)
    def test_existing_root_unsupported_version_and_failure_never_accept(self):
        output=self.root/'lab';output.mkdir();(output/'sentinel').write_text('keep')
        with self.assertRaises(ValueError):self.run_lab()
        self.assertEqual((output/'sentinel').read_text(),'keep')
        (output/'sentinel').unlink();output.rmdir()
        self.openclaw.write_text('#!'+sys.executable+'\nprint("2026.10.4 private value")\n')
        with self.assertRaises(ValueError) as error:self.run_lab()
        self.assertNotIn('private value',str(error.exception));self.assertFalse((output/'lab-report.json').exists())
    def test_receipt_metadata_escape_cannot_select_restored_resource(self):
        self.openclaw.write_text(self.openclaw.read_text().replace("'fixture/payload/state'","'../outside'"))
        with self.assertRaises(ValueError):self.run_lab()
        self.assertFalse((self.root/'lab'/'lab-report.json').exists())
    def test_failure_output_bound_no_report(self):
        self.openclaw.write_text('#!'+sys.executable+'\nimport sys\nif sys.argv[-1:]==["--version"]:print("2026.10.5");sys.exit()\nsys.stdout.write("x"*1000000)\n')
        with self.assertRaises(ValueError):self.run_lab(max_command_bytes=1024)
        self.assertFalse((self.root/'lab'/'lab-report.json').exists())

    def test_explicit_runtime_prefix_supports_physical_script_without_path_lookup(self):
        import inspect
        from trasporto.lab import run_lab
        self.assertIn('node_executable',inspect.signature(run_lab).parameters,'explicit runtime selection is missing')
        runtime=self.root/'fake-node'
        runtime.write_text('#!'+sys.executable+'\nimport os,sys\nassert "NODE_OPTIONS" not in os.environ\nos.execv(sys.executable,[sys.executable,*sys.argv[1:]])\n');runtime.chmod(0o700)
        report=self.run_lab(node_executable=runtime)
        self.assertTrue(report['byte_identity'])
    def test_subprocess_cli_lab_success(self):
        import subprocess
        from pathlib import Path
        source=Path(__file__).resolve().parents[1]/'src'
        result=subprocess.run([sys.executable,'-m','trasporto','lab','--output',str(self.root/'lab'),
            '--openclaw-executable',str(self.openclaw),'--age-executable',str(self.age),'--age-keygen-executable',str(self.keygen),'--json'],
            env={'PYTHONPATH':str(source),'HOME':str(self.root/'unused'),'PATH':'','PRIVATE_SENTINEL':'not inherited','NODE_OPTIONS':'not inherited'},
            cwd=self.root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue(json.loads(result.stdout)['byte_identity'])
        self.assertNotIn(str(self.root),result.stdout)

    def test_versions_backup_exit_and_fixture_corruption_refuse_acceptance(self):
        original=self.openclaw.read_text()
        variants=[original.replace("'runtimeVersion':'2026.10.5'","'runtimeVersion':'2026.10.4'"),
                  original.replace("'verified':True","'verified':False"),
                  original.replace("print(json.dumps({'ok':True,'runtimeVersion':'2026.10.5','assetCount':2}))", "sys.exit(9)")]
        for n,source in enumerate(variants):
            self.openclaw.write_text(source)
            from trasporto.lab import run_lab
            with self.assertRaises(ValueError):run_lab(self.root/f'failed-{n}',openclaw_executable=self.openclaw,age_executable=self.age,age_keygen_executable=self.keygen)
            self.assertFalse((self.root/f'failed-{n}'/'lab-report.json').exists())
        source=original.replace("tar.extractall(target,filter='data')", "tar.extractall(target,filter='data')\n    (target/'fixture/payload/workspace/fixture 空.txt').write_text('corrupt')")
        self.openclaw.write_text(source)
        with self.assertRaises(ValueError):self.run_lab()
        self.assertFalse((self.root/'lab'/'lab-report.json').exists())

    def test_fixture_and_readonly_connections_are_closed_before_official_create(self):
        import sqlite3
        from unittest.mock import patch
        from trasporto import lab
        real_connect=sqlite3.connect;connections=[];original_command=lab._command
        def connect(*args,**kwargs):
            connection=real_connect(*args,**kwargs);connections.append(connection)
            self.addCleanup(connection.close)
            return connection
        def command(executable,args,*rest):
            if args[0]=='create':
                self.assertEqual(len(connections),2)
                for connection in connections:
                    with self.assertRaises(sqlite3.ProgrammingError,msg='fixture connection remains open at official create'):
                        connection.execute('SELECT 1')
            return original_command(executable,args,*rest)
        with patch.object(lab.sqlite3,'connect',side_effect=connect),patch.object(lab,'_command',side_effect=command):
            self.run_lab()
        self.assertEqual(len(connections),3)
        for connection in connections:
            with self.assertRaises(sqlite3.ProgrammingError):connection.execute('SELECT 1')

    def test_fixture_creation_failure_closes_connection(self):
        import sqlite3
        from unittest.mock import patch
        from trasporto import lab
        class FailedInsert(sqlite3.Connection):
            def executemany(self,*args,**kwargs):raise sqlite3.OperationalError('injected fixture insert failure')
        real_connect=sqlite3.connect;connections=[]
        def connect(*args,**kwargs):
            connection=real_connect(*args,**kwargs,factory=FailedInsert);connections.append(connection)
            self.addCleanup(connection.close)
            return connection
        with patch.object(lab.sqlite3,'connect',side_effect=connect):
            with self.assertRaises(ValueError):self.run_lab()
        self.assertEqual(len(connections),1)
        with self.assertRaises(sqlite3.ProgrammingError):connections[0].execute('SELECT 1')
        self.assertFalse((self.root/'lab'/'lab-report.json').exists())

    def test_readonly_verification_query_failure_and_mismatch_close_connections(self):
        import sqlite3
        from unittest.mock import patch
        from trasporto import lab
        database=self.root/'database';db=sqlite3.connect(database)
        try:
            db.execute('CREATE TABLE unrelated (id INTEGER)');db.commit()
        finally:db.close()
        real_connect=sqlite3.connect;connections=[]
        def connect(*args,**kwargs):
            connection=real_connect(*args,**kwargs);connections.append(connection)
            self.addCleanup(connection.close)
            return connection
        with patch.object(lab.sqlite3,'connect',side_effect=connect):
            with self.assertRaises(ValueError):lab._database_check(database,[])
        with self.assertRaises(sqlite3.ProgrammingError):connections[-1].execute('SELECT 1')
        db=real_connect(database)
        try:
            db.execute('CREATE TABLE fixture_records (id INTEGER PRIMARY KEY,value TEXT)');db.commit()
        finally:db.close()
        with patch.object(lab.sqlite3,'connect',side_effect=connect):
            with self.assertRaises(ValueError):lab._database_check(database,[(1,'missing fixture')])
        with self.assertRaises(sqlite3.ProgrammingError):connections[-1].execute('SELECT 1')
