"""Current config can live in state while naming a separate workspace root."""
import tempfile,unittest
from pathlib import Path
from trasporto import relocation
from trasporto.integrity import SafeError,digest,canonical
from s06_fixtures import relocation_fixture
class CrossRootConfig(unittest.TestCase):
 def test_state_config_field_can_refer_to_selected_workspace_root(self):
  with tempfile.TemporaryDirectory() as t:
   f=relocation_fixture(Path(t),root_count=2);d=f.documents[0];d['content']['paths']['workspace']=str(Path(f.machine_profile['source_roots'][1]['path'])/'separate 雪');raw=canonical(d['content'])+b'\n';d.update(bytes=len(raw),sha256=__import__('hashlib').sha256(raw).hexdigest());r=f.rules[0];r.update(source_root_id='root1',target_root_id='root1',before_document_sha256=d['sha256'],before_value_sha256=digest(d['content']['paths']['workspace']))
   try:p=relocation.plan_relocation(f.documents,f.rules,machine_profile=f.machine_profile)
   except SafeError as exc:self.fail('valid independently selected cross-root config reference rejected: '+str(exc))
   self.assertEqual(p['changes'][0]['after_value'],str(Path(f.machine_profile['final_roots'][1]['path'])/'separate 雪'));self.assertEqual(p['inputs']['documents'][0]['root_id'],'root0')
