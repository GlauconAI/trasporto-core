import copy
import unittest
from pathlib import Path
from support import Fixture

class Profiles(Fixture, unittest.TestCase):
    def parse(self, raw=None):
        from trasporto.profiles import validate_profile
        return validate_profile(self.raw if raw is None else raw)
    def test_explicit_profile_and_generic_agents(self):
        from trasporto.profiles import discover_agents
        self.assertEqual(self.parse()['schema'], 1)
        for n in (1,2,10):
            data={'agents':{'list':[{'id':f'worker-{i}','auth':{'token':'not-'+'read'}} for i in range(n)]}}
            self.assertEqual(len(discover_agents(data)), n)
    def test_unknown_fields_and_secret_fields(self):
        for field in ('unknown', 'token', 'password'):
            raw=copy.deepcopy(self.raw);raw[field]='sensitive-value'
            with self.assertRaisesRegex(ValueError,'field') as ctx: self.parse(raw)
            self.assertNotIn('sensitive-value',str(ctx.exception))
    def test_schema_and_exact_versions(self):
        for change in ('schema','version','unsupported'):
            raw=copy.deepcopy(self.raw)
            if change=='schema': raw['schema']=True
            elif change=='version': raw['target']['openclaw_version']='2026.10.6'
            else:
                raw['source']['openclaw_version']=raw['target']['openclaw_version']='2020.1.1'
            with self.assertRaises(ValueError): self.parse(raw)
    def test_containment_and_symlink_ancestors_rejected(self):
        raw=copy.deepcopy(self.raw);raw['staging_root']=str(Path(raw['source']['state_root'])/'child')
        with self.assertRaises(ValueError): self.parse(raw)
        link=self.root/'link';link.symlink_to(Path(self.raw['source']['state_root']),target_is_directory=True)
        raw=copy.deepcopy(self.raw);raw['staging_root']=str(link/'missing')
        with self.assertRaises(ValueError): self.parse(raw)
    def test_resources_are_strict_safe_and_unique(self):
        for field,value in [('path','../escape'),('required',1),('policy','guess'),('root','home')]:
            raw=copy.deepcopy(self.raw);raw['resources'][0][field]=value
            with self.assertRaises(ValueError): self.parse(raw)
        raw=copy.deepcopy(self.raw);raw['resources']*=2
        with self.assertRaises(ValueError): self.parse(raw)
    def test_invalid_agents_rejected(self):
        from trasporto.profiles import discover_agents
        for ids in (['a','a'],['../a'],[None]):
            with self.assertRaises(ValueError): discover_agents({'agents':{'list':[{'id':x} for x in ids]}})
    def test_entries_mapping_agent_discovery_and_bad_container_refusal(self):
        from trasporto.profiles import discover_agents
        self.assertEqual(discover_agents({'agents':{'entries':{'worker-2':{},'worker-1':{'auth':'ignored'}}}}),['worker-1','worker-2'])
        for data in ({'agents':{'entries':[]}}, {'agents':{'entries':{'worker':None}}}, {'agents':{'entries':{},'list':[]}}):
            with self.assertRaises(ValueError):discover_agents(data)
    def test_explicit_nested_workspace_ownership(self):
        raw=copy.deepcopy(self.raw)
        raw['source']['workspace_root']=str(Path(raw['source']['state_root'])/'workspace')
        raw['target']['workspace_root']=str(Path(raw['target']['state_root'])/'workspace')
        raw['resources'].append({'id':'work','root':'workspace','path':'note.md','policy':'include','required':False})
        self.assertEqual(self.parse(raw)['schema'],1)
        raw['resources'].append({'id':'duplicate-work','root':'state','path':'workspace','policy':'include','required':False})
        with self.assertRaises(ValueError):self.parse(raw)
    def test_malformed_field_types_are_safe_value_errors(self):
        for key,value in (('resources',{}),('source',[]),('staging_root',None)):
            raw=copy.deepcopy(self.raw);raw[key]=value
            with self.assertRaises(ValueError):self.parse(raw)
        for field in ('root','policy','id','path'):
            raw=copy.deepcopy(self.raw);raw['resources'][0][field]=[]
            with self.subTest(field=field),self.assertRaises(ValueError):self.parse(raw)
    def test_source_target_and_staging_physical_aliases_rejected(self):
        for kind in ('double-root','case','unicode','missing-case'):
            raw=copy.deepcopy(self.raw)
            if kind=='double-root':raw['target']['state_root']='/'+raw['source']['state_root']
            elif kind=='case':raw['target']['state_root']=str(Path(raw['source']['state_root']).with_name('SOURCE-STATE'))
            elif kind=='unicode':
                import unicodedata
                existing=self.root/'café';existing.mkdir(exist_ok=True)
                raw['source']['state_root']=str(existing)
                raw['staging_root']=str(self.root/unicodedata.normalize('NFD','café')/'new')
            else:
                raw['source']['state_root']=str(self.root/'future-state')
                raw['staging_root']=str(self.root/'FUTURE-STATE'/'child')
            with self.subTest(kind=kind),self.assertRaises(ValueError):self.parse(raw)
    def test_portable_resource_alias_duplicate_ownership_rejected(self):
        raw=copy.deepcopy(self.raw)
        raw['resources'].append({'id':'other','root':'state','path':'CONFIG.JSON','policy':'include','required':False})
        with self.assertRaises(ValueError):self.parse(raw)
        raw=copy.deepcopy(self.raw);raw['source']['workspace_root']=str(Path(raw['source']['state_root'])/'Workspace')
        raw['resources']=[{'id':'one','root':'state','path':'workspace/note.txt','policy':'include','required':True},
                          {'id':'two','root':'workspace','path':'NOTE.TXT','policy':'include','required':True}]
        with self.assertRaises(ValueError):self.parse(raw)
