import copy,hashlib,unittest,tempfile
from pathlib import Path
from trasporto.integrity import SafeError,digest,canonical
from trasporto.layers import verify_layer_manifest
from capture_fixtures import inputs,layers_for

class LayerContracts(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.profile,self.inv,self.caps,self.policy=inputs(Path(self.tmp.name).resolve())
        self.layer=layers_for(self.inv)[0]
    def test_valid_accepted_layer(self):
        self.assertEqual(verify_layer_manifest(self.layer,trusted_digest=digest(self.layer),binding=self.inv['binding']),self.layer)
    def test_unknown_and_bool_refuse(self):
        for change in ({'unknown':True},{'sequence':True},{'sequence':-1},{'schema':'unknown'}):
            with self.subTest(change=change):
                layer=dict(self.layer,**change)
                with self.assertRaises(SafeError):verify_layer_manifest(layer,trusted_digest=digest(layer),binding=self.inv['binding'])
    def test_digest_domains_and_binding(self):
        with self.assertRaises(SafeError):verify_layer_manifest(self.layer,trusted_digest=hashlib.sha256(canonical(self.layer)+b'\n').hexdigest(),binding=self.inv['binding'])
        with self.assertRaises(SafeError):verify_layer_manifest(self.layer,trusted_digest=digest(self.layer),binding=dict(self.inv['binding'],epoch=3))
    def test_entry_digest_join_refuses(self):
        self.layer['entry_manifest_digest']='b'*64
        with self.assertRaises(SafeError):verify_layer_manifest(self.layer,trusted_digest=digest(self.layer),binding=self.inv['binding'])

class TransferContracts(unittest.TestCase):
    def test_reject_partition_gap_duplicate_empty_and_receipt_change(self):
        from trasporto.layers import _validate_transfer
        from capture_fixtures import H
        r={'schema':1,'algorithm':'age-1.3.2-X25519','operation':'op','generation':'gen','plan_digest':H,'plaintext':{'bytes':0,'sha256':hashlib.sha256(b'').hexdigest()},'ciphertext':{'bytes':1,'sha256':H}}
        s={'shard_id':'s','index':0,'offset':0,'plaintext':r['plaintext'],'ciphertext':{'path':'s.age',**r['ciphertext']},'receipt':r,'receipt_digest':digest(r)}
        f={'path':'capture-set.json','bytes':0,'sha256':r['plaintext']['sha256']}
        t={'binding':{'operation_id':'op','generation_id':'gen'},'capture_plan_digest':H,'payloads':[{'payload_id':'p','file':f,'shards':[s]}],'capture_set':f,'supplement_layers':[]}
        _validate_transfer(t)
        for mutate in (lambda x:x['payloads'][0]['shards'][0].update(offset=1),lambda x:x['payloads'].append(copy.deepcopy(x['payloads'][0])),lambda x:x['payloads'][0]['shards'].append(copy.deepcopy(s)),lambda x:x['payloads'][0]['shards'][0].update(receipt_digest='b'*64)):
            candidate=copy.deepcopy(t);mutate(candidate)
            with self.assertRaises(SafeError):_validate_transfer(candidate)
    def test_owned_cleanup_retains_foreign_and_replaced(self):
        from trasporto.transport import OwnedTree
        with tempfile.TemporaryDirectory() as d:
            tree=OwnedTree(Path(d).resolve());file=tree.write('a',b'original');(tree.root/'foreign').write_text('foreign')
            with self.assertRaises(SafeError):tree.cleanup()
            self.assertEqual(file.read_bytes(),b'original');self.assertTrue((tree.root/'foreign').exists())

class SourceSealingContracts(unittest.TestCase):
    def test_public_source_sealer_has_explicit_contract(self):
        import inspect
        import trasporto.layers as module
        self.assertTrue(callable(getattr(module,'seal_layers',None)),'public source sealer missing')
        self.assertEqual(str(inspect.signature(module.seal_layers)), '(capture, supplement, *, policy, backend)')

class TransportOwnedCleanup(unittest.TestCase):
    def test_unknown_transport_child_is_retained_not_recursively_deleted(self):
        import sys
        from trasporto.transport import seal_file
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();source=root/'source';source.write_bytes(b'source retained');tool=root/'age-double';tool.write_text('#!'+sys.executable+'\nimport pathlib,sys\nif sys.argv[1:]==["--version"]:print("v1.3.2");sys.exit()\npathlib.Path(sys.argv[2]).parent.joinpath("foreign").write_bytes(b"foreign retained")\nsys.stdout.buffer.write(b"FAKE:"+sys.stdin.buffer.read())\n');tool.chmod(0o700)
            with self.assertRaises(SafeError):seal_file(source,root/'cipher',executable=tool,recipient='age1'+'q'*58,operation='unit',generation='unit',plan_digest='a'*64)
            stages=list(root.glob('.trasporto-transport-*'));self.assertEqual(len(stages),1);self.assertEqual((stages[0]/'foreign').read_bytes(),b'foreign retained');self.assertEqual(source.read_bytes(),b'source retained')
