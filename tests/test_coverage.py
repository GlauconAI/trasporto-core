import copy
import tempfile
import unittest
from pathlib import Path
from trasporto.integrity import SafeError,digest
from capture_fixtures import inputs,layers_for,H

class Coverage(unittest.TestCase):
    def api(self):
        try:from trasporto.coverage import reconcile_layers
        except ImportError:self.fail('missing S04 API')
        return reconcile_layers
    def test_exact_sets_variable_counts_and_deferred_not_restore(self):
        reconcile=self.api()
        for count in (1,2,4):
            with tempfile.TemporaryDirectory() as d:
                p,i,c,policy=inputs(Path(d).resolve())
                i['entries']=[dict(i['entries'][0],key={'root_id':'state','path':f'note{n}'}) for n in range(count)]
                layers=layers_for(i);out=reconcile(i,layers,policy=policy)
                self.assertTrue(out['source_coverage_complete']);self.assertTrue(out['restore_coverage_complete']);self.assertEqual(len(out['accounted_keys']),count)
                i['entries'][0]['disposition']='git-base';layers[0]['entries'].pop(0);layers[0]['entry_manifest_digest']=digest(layers[0]['entries'])
                if not layers[0]['entries']:layers=[]
                out=reconcile(i,layers,policy=policy);self.assertTrue(out['source_coverage_complete']);self.assertFalse(out['restore_coverage_complete'])
                policy['coverage_scope']='restore-complete';out=reconcile(i,layers,policy=policy);self.assertFalse(out['restore_coverage_complete']);self.assertIn('deferred-restore',out['blockers'])
    def test_missing_extra_duplicate_and_db_delta_refuse(self):
        reconcile=self.api()
        for fault in ['missing','extra','duplicate','db','delta','alias','metadata']:
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                p,i,c,policy=inputs(Path(d).resolve());layers=layers_for(i);e=layers[0]['entries'][0]
                if fault=='missing':layers=[]
                if fault=='extra':e['key']['path']='other'
                if fault=='duplicate':layers[0]['entries'].append(copy.deepcopy(e))
                if fault=='db':e['database_id']='global'
                if fault=='delta':e['authority']='ordered-non-db-delta';e['base_entry_sha256']=H
                if fault=='alias':
                    extra=copy.deepcopy(i['entries'][0]);extra['key']['path']='NOTE.TXT';i['entries'].append(extra)
                if fault=='metadata':e['mode']=0o777
                if layers:layers[0]['entry_manifest_digest']=digest(layers[0]['entries'])
                with self.assertRaisesRegex(SafeError,'coverage-conflict'):reconcile(i,layers,policy=policy)
