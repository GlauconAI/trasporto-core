"""Opt-in actual-age tests; no PATH discovery or embedded test keys."""
import os
import subprocess
import unittest
from pathlib import Path
from support import Fixture
from trasporto.integrity import SafeError,digest

@unittest.skipUnless(os.environ.get('TRASPORTO_TEST_AGE') and os.environ.get('TRASPORTO_TEST_AGE_KEYGEN'),
    'real age integration requires explicit TRASPORTO_TEST_AGE and TRASPORTO_TEST_AGE_KEYGEN')
class RealAge(Fixture,unittest.TestCase):
    def test_actual_roundtrip_wrong_key_tamper_truncation_no_publication(self):
        from trasporto.transport import seal_file,unseal_file
        age=Path(os.environ['TRASPORTO_TEST_AGE']);keygen=Path(os.environ['TRASPORTO_TEST_AGE_KEYGEN'])
        self.assertTrue(age.is_absolute());self.assertTrue(keygen.is_absolute())
        keys=[]
        for n in range(2):
            key=self.root/f'key-{n}'
            subprocess.run([str(keygen),'-o',str(key)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=10,env={'PATH':os.defpath})
            key.chmod(0o600);keys.append(key)
        recipient=next(line.split(': ',1)[1] for line in keys[0].read_text().splitlines() if line.startswith('# public key: '))
        source=self.root/'source';source.write_bytes(b'generated fixture only\x00'*10000)
        cipher=self.root/'cipher';bindings={'operation':'actual-age','generation':'one','plan_digest':'a'*64}
        r=seal_file(source,cipher,executable=age,recipient=recipient,**bindings)
        args=dict(executable=age,identity=keys[0],receipt=r,trusted_receipt_digest=digest(r),expected_operation='actual-age',expected_generation='one',expected_plan_digest='a'*64)
        unseal_file(cipher,self.root/'recovered',**args)
        self.assertEqual(source.read_bytes(),(self.root/'recovered').read_bytes())
        with self.assertRaises(SafeError):unseal_file(cipher,self.root/'wrong',**dict(args,identity=keys[1]))
        self.assertFalse((self.root/'wrong').exists())
        original=cipher.read_bytes()
        for name,data in (('truncated',original[:-20]),('tampered',original[:-1]+bytes([original[-1]^1]))):
            cipher.write_bytes(data)
            # Independently rebind metadata to ensure age, not the checksum, refuses.
            import hashlib
            changed=dict(r,ciphertext={'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()})
            with self.assertRaises(SafeError):unseal_file(cipher,self.root/name,**dict(args,receipt=changed,trusted_receipt_digest=digest(changed)))
            self.assertFalse((self.root/name).exists())
