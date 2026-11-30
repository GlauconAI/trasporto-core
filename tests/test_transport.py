import importlib.util
import hashlib
import os
import sys
import unittest
from pathlib import Path
from support import Fixture
from trasporto.integrity import SafeError, digest

RECIPIENT='age1'+'q'*58
IDENTITY='AGE-SECRET-KEY-1'+'Q'*58

class Transport(Fixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.age=self.root/'fake-age'
        self.age.write_text('#!'+sys.executable+'\n'+'''import sys,time
if sys.argv[1:]==['--version']: print('v1.3.2');sys.exit()
data=sys.stdin.buffer.read()
if '-d' in sys.argv:
    if not data.startswith(b'FAKE:'):sys.stderr.write('PRIVATE FAILURE');sys.exit(9)
    data=data[5:]
else:data=b'FAKE:'+data
sys.stdout.buffer.write(data)
''');self.age.chmod(0o700)
        self.source=self.root/'plain';self.source.write_bytes(b'generated backup\x00payload')
        self.identity=self.root/'identity';self.identity.write_text('# native fixture\n'+IDENTITY+'\n');self.identity.chmod(0o600)
        self.bind={'operation':'lab-1','generation':'generation-1','plan_digest':'a'*64}
    def seal(self,**kw):
        self.assertIsNotNone(importlib.util.find_spec("trasporto.transport"), "transport adapter is missing")
        from trasporto.transport import seal_file
        args=dict(executable=self.age,recipient=RECIPIENT,**self.bind);args.update(kw)
        return seal_file(self.source,self.root/'cipher',**args)
    def unseal(self,record,**kw):
        from trasporto.transport import unseal_file
        args=dict(executable=self.age,identity=self.identity,receipt=record,trusted_receipt_digest=digest(record),expected_operation=self.bind['operation'],expected_generation=self.bind['generation'],expected_plan_digest=self.bind['plan_digest']);args.update(kw)
        return unseal_file(self.root/'cipher',self.root/'recovered',**args)
    def test_explicit_seal_unseal_private_no_replace(self):
        self.assertIsNotNone(importlib.util.find_spec("trasporto.transport"), "transport adapter is missing")
        from trasporto import transport
        self.assertTrue(callable(getattr(transport,'seal_file',None)))
        r=self.seal();self.assertEqual(r['plaintext']['bytes'],self.source.stat().st_size)
        self.assertEqual(r['plaintext']['sha256'],hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertEqual(r['operation'],'lab-1');self.assertEqual(r['generation'],'generation-1')
        self.assertNotIn(IDENTITY,str(r));self.assertNotIn(str(self.root),str(r))
        self.unseal(r);self.assertEqual((self.root/'recovered').read_bytes(),self.source.read_bytes())
        self.assertEqual((self.root/'recovered').stat().st_mode&0o777,0o600)
        with self.assertRaises(SafeError):self.seal()
        with self.assertRaises(SafeError):self.unseal(r)
    def test_trusted_digest_and_independent_bindings_required_before_publish(self):
        r=self.seal()
        for changed in ({'trusted_receipt_digest':'b'*64},{'expected_operation':'other'},{'expected_generation':'other'},{'expected_plan_digest':'b'*64},{'receipt':dict(r,unknown=True)}):
            with self.subTest(changed=list(changed)),self.assertRaises(SafeError):self.unseal(r,**changed)
            self.assertFalse((self.root/'recovered').exists())
    def test_ciphertext_tamper_truncation_and_plaintext_metadata_refused(self):
        r=self.seal();cipher=self.root/'cipher';original=cipher.read_bytes()
        for data in (original[:-1],b'tampered'):
            cipher.write_bytes(data)
            with self.assertRaises(SafeError):self.unseal(r)
            self.assertFalse((self.root/'recovered').exists())
        cipher.write_bytes(original)
        r['plaintext']['sha256']='f'*64
        with self.assertRaises(SafeError):self.unseal(r)
        self.assertFalse((self.root/'recovered').exists())
    def test_failures_timeout_and_output_bound_cleanup_owned_partials(self):
        import time
        from unittest.mock import patch
        from trasporto.transport import OwnedTree
        def check_stages(before,error):
            current=set(self.root.glob('.trasporto-transport-*'));created=current-before
            self.assertTrue(before<=current,'previously retained scratch was removed')
            if 'cleanup-unknown' in str(error):
                self.assertTrue(created,'uncertain owned scratch must be retained')
                for path in created:self.assertEqual(path.stat().st_mode&0o777,0o700)
            else:self.assertEqual(created,set())
        self.assertIsNotNone(importlib.util.find_spec("trasporto.transport"), "transport adapter is missing")
        for body,options in [('import sys;print("private stderr",file=sys.stderr);sys.exit(4)',{}),('import time;time.sleep(5)',{'timeout':0.1}),('import sys;sys.stdout.buffer.write(b"x"*20000)',{'max_output_bytes':100})]:
            self.age.write_text('#!'+sys.executable+'\nimport sys\nif sys.argv[1:]==["--version"]:print("v1.3.2");sys.exit()\n'+body)
            before=set(self.root.glob('.trasporto-transport-*'))
            with self.subTest(body=body),self.assertRaises(SafeError) as error:self.seal(**options)
            self.assertNotIn('private stderr',str(error.exception));self.assertFalse((self.root/'cipher').exists())
            check_stages(before,error.exception)
        # The total deadline also covers identity-ledger cleanup. Simulate its
        # deterministic exhaustion on refusal: never delete after that deadline
        # or claim an uncertain cleanup succeeded merely to satisfy a fixture.
        self.age.write_text('#!'+sys.executable+'\nimport sys\nif sys.argv[1:]==["--version"]:print("v1.3.2");sys.exit()\nsys.exit(4)\n')
        before=set(self.root.glob('.trasporto-transport-*'));cleanup=OwnedTree.cleanup
        def exhausted(tree,**kw):return cleanup(tree,deadline=time.monotonic()-1)
        with patch.object(OwnedTree,'cleanup',autospec=True,side_effect=exhausted):
            with self.assertRaisesRegex(SafeError,'cleanup-unknown') as error:self.seal()
        check_stages(before,error.exception);self.assertFalse((self.root/'cipher').exists())
    def test_native_identity_permissions_links_modes_and_aliases(self):
        r=self.seal()
        self.identity.chmod(0o644)
        with self.assertRaises(SafeError):self.unseal(r)
        self.identity.chmod(0o600);os.link(self.identity,self.root/'identity-alias')
        with self.assertRaises(SafeError):self.unseal(r)
        (self.root/'identity-alias').unlink();self.identity.write_text(IDENTITY+'\n'+IDENTITY+'\n')
        with self.assertRaises(SafeError):self.unseal(r)
        self.assertIsNotNone(importlib.util.find_spec("trasporto.transport"), "transport adapter is missing")
        from trasporto.transport import seal_file
        with self.assertRaises(SafeError):seal_file(self.source,self.source,executable=self.age,recipient=RECIPIENT,**self.bind)
        with self.assertRaises(SafeError):self.seal(recipient='ssh-rsa not-native')
        with self.assertRaises(SafeError):self.seal(max_input_bytes=1)
        with self.assertRaises(SafeError):self.seal(timeout=0)
    def test_version_mismatch_is_safe(self):
        self.age.write_text('#!'+sys.executable+'\nprint("v0.0.1 PRIVATE")\n')
        with self.assertRaises(SafeError) as error:self.seal()
        self.assertNotIn('PRIVATE',str(error.exception));self.assertFalse((self.root/'cipher').exists())

    def test_failed_authenticated_plaintext_is_not_published(self):
        r=self.seal()
        self.age.write_text('#!'+sys.executable+'\nimport sys\nif sys.argv[1:]==["--version"]:print("v1.3.2");sys.exit()\nsys.stdout.buffer.write(b"unauthenticated plaintext");sys.exit(8)\n')
        with self.assertRaises(SafeError):self.unseal(r)
        self.assertFalse((self.root/'recovered').exists())
        self.assertFalse(list(self.root.glob('.trasporto-transport-*')))
    def test_existing_destination_created_by_child_is_never_replaced(self):
        self.age.write_text('#!'+sys.executable+'\nimport sys,pathlib\nif sys.argv[1:]==["--version"]:print("v1.3.2");sys.exit()\npathlib.Path('+repr(str(self.root/'cipher'))+').write_bytes(b"other owner")\nsys.stdout.buffer.write(b"cipher")\n')
        with self.assertRaises(SafeError):self.seal()
        self.assertEqual((self.root/'cipher').read_bytes(),b'other owner')

    def test_low_space_and_unknown_lookup_refuse_before_process(self):
        from unittest.mock import patch
        from trasporto import transport
        with patch.object(transport.shutil,'disk_usage',return_value=type('Space',(),{'free':0})()):
            with self.assertRaises(SafeError):self.seal()
        self.assertFalse((self.root/'cipher').exists())
        original=Path.lstat
        def unknown(path,*a,**kw):
            if path==self.root/'cipher':raise PermissionError('private lookup')
            return original(path,*a,**kw)
        with patch.object(Path,'lstat',unknown):
            with self.assertRaises(SafeError) as error:self.seal()
        self.assertNotIn('private lookup',str(error.exception))
    def test_symlink_ancestors_hardlinks_and_portable_output_aliases_refused(self):
        from trasporto.transport import seal_file
        linked=self.root/'linked';linked.symlink_to(self.root,target_is_directory=True)
        for destination in (linked/'cipher',self.source.with_name('PLAIN')):
            with self.assertRaises(SafeError):seal_file(self.source,destination,executable=self.age,recipient=RECIPIENT,**self.bind)
        os.link(self.source,self.root/'hardlink')
        with self.assertRaises(SafeError):self.seal()
        self.assertFalse((self.root/'cipher').exists())
    def test_malformed_receipt_types_no_key_mode_fallback(self):
        import copy
        r=self.seal()
        for field,value in (('schema',True),('algorithm','ssh'),('plaintext',{'bytes':True,'sha256':'a'*64}),('generation',[])):
            bad=copy.deepcopy(r);bad[field]=value
            with self.assertRaises(SafeError):self.unseal(bad)
        for text in ('ssh-rsa fake',IDENTITY+'\n'+IDENTITY,'AGE-PLUGIN-FAKE-1'):
            self.identity.write_text(text)
            with self.assertRaises(SafeError):self.unseal(r)
        self.assertFalse((self.root/'recovered').exists())
