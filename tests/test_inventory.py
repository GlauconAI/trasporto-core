import unittest
from pathlib import Path
from support import Fixture

class Inventory(Fixture,unittest.TestCase):
    def inventory(self):
        from trasporto.profiles import validate_profile
        from trasporto.inventory import inventory
        return inventory(validate_profile(self.raw))
    def test_metadata_coverage_and_no_content_reads(self):
        root=Path(self.raw['source']['state_root']);(root/'config.json').chmod(0)
        result=self.inventory()
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]['policy'],'include')
        self.assertEqual(result[0]['entries'][0]['path'],'config.json')
        self.assertNotIn('content',str(result))
    def test_required_external_missing_and_links_are_blockers(self):
        for state in ('external','missing','link'):
            with self.subTest(state=state):
                item=self.raw['resources'][0]
                item['policy']='external' if state=='external' else 'include'
                if state=='missing':item['path']='missing'
                if state=='link':
                    item['path']='link';(Path(self.raw['source']['state_root'])/'link').symlink_to(self.root)
                self.assertEqual(self.inventory()[0]['policy'],'blocker')
    def test_optional_missing_and_all_declared_policies_preserved(self):
        self.raw['resources']=[]
        for i,p in enumerate(('include','rebuild','reauth','external','exclude')):
            self.raw['resources'].append({'id':f'r{i}','root':'state','path':f'missing{i}', 'policy':p,'required':False})
        result=self.inventory()
        self.assertEqual(len(result),5)
        self.assertEqual({x['id'] for x in result},{f'r{i}' for i in range(5)})
        self.assertEqual(result[0]['policy'],'exclude')
        self.assertEqual([x['policy'] for x in result[1:]],['rebuild','reauth','external','exclude'])
    def test_nested_symlink_is_not_followed(self):
        root=Path(self.raw['source']['state_root']);d=root/'tree';d.mkdir();(d/'link').symlink_to(self.root)
        self.raw['resources'][0]['path']='tree'
        result=self.inventory()[0]
        self.assertEqual(result['policy'],'blocker')
        self.assertFalse(any('config.json' in x['path'] for x in result['entries']))
