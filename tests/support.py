import copy
import tempfile
from pathlib import Path

VERSION = '2026.10.5'
def profile_at(root):
    root = Path(root)
    return {
        'schema': 1, 'machine_id': 'operator-a',
        'source': {'machine_id': 'host-a', 'state_root': str(root/'source-state'),
                   'workspace_root': str(root/'source-workspace'), 'openclaw_version': VERSION},
        'target': {'machine_id': 'host-b', 'state_root': str(root/'target-state'),
                   'workspace_root': str(root/'target-workspace'), 'openclaw_version': VERSION},
        'staging_root': str(root/'staging'),
        'resources': [ {'id': 'config', 'root': 'state', 'path': 'config.json',
                        'policy': 'include', 'required': True} ]}

class Fixture:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='trasporto test 空 ')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.raw = profile_at(self.root)
        for side in ('source', 'target'):
            for kind in ('state_root', 'workspace_root'):
                Path(self.raw[side][kind]).mkdir()
        (Path(self.raw['source']['state_root'])/'config.json').write_text('{}')
