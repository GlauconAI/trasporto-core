"""Real chunk hashing at the native restore ingress; no native interop claim.

The full generated native9 reproducer is separate. These unit cases use the
actual RestoreRun constructor and real file/SHA256 chunks; no hash result is
stubbed. No later readback or native command may start after the outer expiry.
"""
import hashlib,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from trasporto import capture_backends as cb,restore
from trasporto.integrity import SafeError,canonical
from trasporto.transport import OwnedTree
from restore_unit_fixtures import fixture_at

class NativeRestoreArtifactDeadline(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve();f=fixture_at(self.root)
        tree=OwnedTree(f['scratch'],prefix='.native-deadline-unit-')
        self.run=restore._RestoreRun(f['plan'],f['backends']['execution_context'],tree,time.monotonic()+60)
        data=b'x'*(10*65536+20480);self.artifact=tree.write('payloads/native/database.sqlite',data)
        descriptor={'path':'native/database.sqlite','bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
        manifest={'schemaVersion':1,'snapshotId':'generated-unit','createdAt':'2026-11-13T00:00:00Z','database':{'role':'global','basename':'openclaw.sqlite','userVersion':20},'artifact':{'path':'database.sqlite','sizeBytes':len(data),'sha256':descriptor['sha256']}}
        tree.write('payloads/native/manifest.json',canonical(manifest))
        self.entry={'database_id':'global','artifact':descriptor,'provider_manifest':{'path':'native/manifest.json'}}
        self.db={'database_id':'global','database_type':'global','agent_id':None}
        self.backend=object.__new__(cb.OfficialCaptureBackend)
    def check_expiry(self,remaining):
        clock=time.monotonic;offset=[0.];events=[];calls=[];real_sha=hashlib.sha256;metadata=cb._metadata
        self.run.deadline=clock()+remaining;run=self.run
        class Hash:
            def __init__(self,*a,**kw):self.inner=real_sha(*a,**kw)
            def update(self,chunk):
                events.append({'bytes':len(chunk),'remaining':run.deadline-(clock()+offset[0])})
                self.inner.update(chunk)
                if len(events)==1:offset[0]+=1.25
            def __getattr__(self,key):return getattr(self.inner,key)
        def hashed(path,*a,**kw):
            calls.append(kw.get('deadline'));return metadata(path,*a,**kw)
        with patch.object(restore._RestoreRun,'database',return_value=self.db),patch.object(cb,'_metadata',side_effect=hashed),patch.object(hashlib,'sha256',Hash),patch.object(time,'monotonic',side_effect=lambda:clock()+offset[0]),patch.object(cb,'readback_database',side_effect=AssertionError('expired readback')) as readback,patch.object(self.backend,'_call',side_effect=AssertionError('expired native command')) as native:
            with self.assertRaisesRegex(SafeError,'budget-exceeded'):
                self.backend.restore_database(self.entry,self.run.runtime/'global.sqlite',self.run)
        readback.assert_not_called();native.assert_not_called()
        self.assertEqual(sum(e['remaining']<=0 for e in events),0,'real artifact chunks continued after outer expiry')
        self.assertEqual(len(events),1 if remaining>0 else 0)
        self.assertEqual(calls,[self.run.deadline],'native artifact hash did not receive original outer deadline')
        self.assertFalse(self.run.runtime.exists())
    def test_expiry_after_first_real_chunk_stops_remaining_chunks_and_downstream(self):self.check_expiry(.5)
    def test_already_exhausted_budget_starts_no_real_chunk_or_downstream(self):self.check_expiry(-.1)
