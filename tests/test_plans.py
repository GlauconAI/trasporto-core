import copy
import json
import unittest
from pathlib import Path
from support import Fixture

class Plans(Fixture,unittest.TestCase):
    def make(self):
        from trasporto.profiles import validate_profile
        from trasporto.plans import make_plan
        return make_plan(validate_profile(self.raw), 'operation-1')
    def test_stable_hash_and_trusted_binding(self):
        from trasporto.integrity import digest
        from trasporto.plans import verify_plan
        p=self.make();self.assertEqual(p,self.make());self.assertEqual(len(p['generation']),64)
        self.assertEqual(verify_plan(p,digest(p)),p)
        modified=copy.deepcopy(p);modified['profile']['machine_id']='changed'
        with self.assertRaises(ValueError):verify_plan(modified,digest(p))
        with self.assertRaises(ValueError):verify_plan(modified,digest(modified))
    def test_no_overwrite_and_private_file(self):
        from trasporto.plans import write_plan
        p=self.make();path=self.root/'plan.json';write_plan(path,p)
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        before=path.read_bytes()
        with self.assertRaises(ValueError):write_plan(path,p)
        self.assertEqual(path.read_bytes(),before)
    def test_blockers_are_explicit(self):
        self.raw['resources'][0]['path']='missing'
        self.assertEqual(self.make()['blockers'],['config'])
    def test_duplicate_json_keys_rejected(self):
        from trasporto.integrity import read_json
        p=self.root/'input.json';p.write_text('{"schema":1,"schema":2}')
        with self.assertRaises(ValueError): read_json(p)
    def test_forged_inventory_and_blocker_inconsistency_rejected(self):
        from trasporto.integrity import digest
        from trasporto.plans import verify_plan
        for edit in ('policy','path','blockers','entry','required'):
            p=self.make()
            if edit=='blockers':p['blockers']=['config']
            elif edit=='entry':p['inventory'][0]['entries']=[None]
            elif edit=='policy':p['inventory'][0]['policy']='external'
            elif edit=='required':p['inventory'][0]['required']=False
            else:p['inventory'][0]['path']='different'
            p['generation']=digest({k:v for k,v in p.items() if k!='generation'})
            with self.subTest(edit=edit),self.assertRaises(ValueError):verify_plan(p,digest(p))
    def test_malformed_inventory_identifier_is_safe(self):
        from trasporto.integrity import digest
        from trasporto.plans import verify_plan
        p=self.make();p['inventory'][0]['id']=[]
        p['generation']=digest({k:v for k,v in p.items() if k!='generation'})
        with self.assertRaises(ValueError):verify_plan(p,digest(p))
