"""Explicit opt-in upstream full generated-fixture laboratory."""
import os
import unittest
from support import Fixture

@unittest.skipUnless(all(os.environ.get(name) for name in ('TRASPORTO_TEST_OPENCLAW','TRASPORTO_TEST_AGE','TRASPORTO_TEST_AGE_KEYGEN')),
    'real official lab requires explicit TRASPORTO_TEST_OPENCLAW, TRASPORTO_TEST_AGE and TRASPORTO_TEST_AGE_KEYGEN')
class RealOfficialLab(Fixture,unittest.TestCase):
    def test_generated_full_official_age_roundtrip(self):
        from trasporto.lab import run_lab
        result=run_lab(self.root/'official lab 空',openclaw_executable=os.environ['TRASPORTO_TEST_OPENCLAW'],
            age_executable=os.environ['TRASPORTO_TEST_AGE'],age_keygen_executable=os.environ['TRASPORTO_TEST_AGE_KEYGEN'],
            node_executable=os.environ.get('TRASPORTO_TEST_NODE'))
        self.assertEqual(result['mode'],'single-host-isolated-lab-only')
        self.assertTrue(result['official_full_archive_verified']);self.assertTrue(result['sqlite_integrity']);self.assertTrue(result['byte_identity'])
        self.assertIn('production-adoption',result['unverified'])
