import hashlib
import io
import shutil
import tarfile
import unittest
from pathlib import Path
from support import Fixture

class Archives(Fixture,unittest.TestCase):
    def make(self):
        from trasporto.archive import create_synthetic
        src=self.root/'synthetic fixture';src.mkdir();(src/'工作 file').write_bytes(b'\x00fixture\xff')
        (src/'empty').mkdir()
        archive=self.root/'fixture.tar';trusted=create_synthetic(src,archive)
        return src,archive,trusted
    def extract(self,archive,trusted,target=None,**kw):
        from trasporto.archive import extract_synthetic
        return extract_synthetic(archive,target or self.root/'restored',trusted_digest=trusted,
                                 forbidden_roots=[Path(self.raw['source']['state_root'])],**kw)
    def malicious(self,members):
        path=self.root/'malicious.tar'
        with tarfile.open(path,'w') as tar:
            for member,data in members:
                tar.addfile(member,io.BytesIO(data) if data else None)
        return path,hashlib.sha256(path.read_bytes()).hexdigest()
    def test_round_trip_exact_bytes_private_stage_and_empty_directories(self):
        src,archive,trusted=self.make();target=self.extract(archive,trusted)
        self.assertEqual((target/'工作 file').read_bytes(),(src/'工作 file').read_bytes())
        self.assertTrue((target/'empty').is_dir());self.assertEqual(target.stat().st_mode&0o777,0o700)
    def test_tamper_existing_live_and_symlink_destinations_rejected(self):
        src,archive,trusted=self.make()
        with self.assertRaises(ValueError):self.extract(archive,'0'*64)
        existing=self.root/'existing';existing.mkdir();marker=existing/'marker';marker.write_text('keep')
        with self.assertRaises(ValueError):self.extract(archive,trusted,existing)
        self.assertEqual(marker.read_text(),'keep')
        with self.assertRaises(ValueError):self.extract(archive,trusted,Path(self.raw['source']['state_root'])/'bad')
        link=self.root/'link';link.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(ValueError):self.extract(archive,trusted,link/'bad')
    def test_member_size_and_total_bounds(self):
        _,archive,trusted=self.make()
        for kw in ({'max_members':1},{'max_bytes':1},{'max_member_bytes':1}):
            with self.subTest(kw=kw),self.assertRaises(ValueError):self.extract(archive,trusted,**kw)
        self.assertFalse((self.root/'restored').exists())
    def test_duplicate_traversal_links_devices_and_sparse_rejected(self):
        from trasporto.archive import MARKER
        for kind in ('traversal','absolute','duplicate','symlink','hardlink','device','sparse'):
            with self.subTest(kind=kind):
                marker=tarfile.TarInfo('TRASPORTO_SYNTHETIC');marker.size=len(MARKER)
                info=tarfile.TarInfo('../escape' if kind=='traversal' else '/escape' if kind=='absolute' else 'file')
                if kind=='symlink':info.type=tarfile.SYMTYPE;info.linkname='../escape'
                if kind=='hardlink':info.type=tarfile.LNKTYPE;info.linkname='TRASPORTO_SYNTHETIC'
                if kind=='device':info.type=tarfile.CHRTYPE
                if kind=='sparse':info.type=tarfile.GNUTYPE_SPARSE
                members=[(marker,MARKER),(info,b'')]
                if kind=='duplicate':members.append((info,b''))
                archive,trusted=self.malicious(members)
                with self.assertRaises(ValueError):self.extract(archive,trusted)
                self.assertFalse((self.root/'restored').exists());self.assertFalse((self.root.parent/'escape').exists())
    def test_marker_required_and_truncation_has_no_partial_output(self):
        info=tarfile.TarInfo('file');info.size=1
        archive,trusted=self.malicious([(info,b'x')])
        with self.assertRaises(ValueError):self.extract(archive,trusted)
        _,archive,trusted=self.make();archive.write_bytes(archive.read_bytes()[:100])
        with self.assertRaises(ValueError):self.extract(archive,hashlib.sha256(archive.read_bytes()).hexdigest())
        self.assertFalse((self.root/'restored').exists())
        self.assertEqual(list(self.root.glob('.trasporto-stage-*')),[])
    def test_create_refuses_links_and_overwrite(self):
        from trasporto.archive import create_synthetic
        src,archive,_=self.make();before=archive.read_bytes()
        with self.assertRaises(ValueError):create_synthetic(src,archive)
        self.assertEqual(archive.read_bytes(),before)
        (src/'link').symlink_to(self.root)
        with self.assertRaises(ValueError):create_synthetic(src,self.root/'new.tar')
        self.assertFalse((self.root/'new.tar').exists())
    def test_create_bounds_count_marker_and_interrupted_tree_cleans_stage(self):
        from trasporto.archive import create_synthetic,MARKER
        src=self.root/'empty-fixture';src.mkdir()
        with self.assertRaises(ValueError):create_synthetic(src,self.root/'too-small.tar',max_bytes=len(MARKER)-1)
        marker=tarfile.TarInfo('TRASPORTO_SYNTHETIC');marker.size=len(MARKER)
        file=tarfile.TarInfo('parent');file.size=1
        nested=tarfile.TarInfo('parent/child');nested.size=1
        archive,trusted=self.malicious([(marker,MARKER),(file,b'x'),(nested,b'y')])
        with self.assertRaises(ValueError):self.extract(archive,trusted)
        self.assertFalse((self.root/'restored').exists());self.assertEqual(list(self.root.glob('.trasporto-stage-*')),[])
    def test_portable_member_aliases_and_truncated_end_are_rejected(self):
        from trasporto.archive import MARKER
        marker=tarfile.TarInfo('TRASPORTO_SYNTHETIC');marker.size=len(MARKER)
        a=tarfile.TarInfo('Dir');a.type=tarfile.DIRTYPE
        b=tarfile.TarInfo('dir');b.type=tarfile.DIRTYPE
        archive,trusted=self.malicious([(marker,MARKER),(a,b''),(b,b'')])
        with self.assertRaises(ValueError):self.extract(archive,trusted)
    def test_truncated_end_is_rejected(self):
        _,archive,_=self.make();archive.write_bytes(archive.read_bytes()[:4096])
        with self.assertRaises(ValueError):self.extract(archive,hashlib.sha256(archive.read_bytes()).hexdigest())
    def test_forbidden_live_aliases_never_publish(self):
        _,archive,trusted=self.make()
        live=Path(self.raw['source']['state_root'])
        for alias in (Path('/'+str(live)),live.with_name('SOURCE-STATE')):
            target=alias/'restored'
            with self.subTest(alias=alias.name),self.assertRaises(ValueError):self.extract(archive,trusted,target)
            with self.subTest(boundary='no-publication',alias=alias.name):self.assertFalse((live/'restored').exists())
            if (live/'restored').exists():shutil.rmtree(live/'restored')
    def test_unicode_forbidden_alias_is_rejected(self):
        import unicodedata
        from trasporto.archive import extract_synthetic
        _,archive,trusted=self.make()
        live=self.root/'café';live.mkdir()
        alias=self.root/unicodedata.normalize('NFD','café')
        with self.assertRaises(ValueError):extract_synthetic(archive,alias/'new',trusted_digest=trusted,forbidden_roots=[live])
        self.assertFalse((live/'new').exists())
    def test_creation_reserves_case_alias_of_marker(self):
        from trasporto.archive import create_synthetic
        fixture=self.root/'marker-fixture';fixture.mkdir();(fixture/'trasporto_synthetic').write_text('reserved alias')
        target=self.root/'marker-alias.tar'
        with self.assertRaises(ValueError):create_synthetic(fixture,target)
        self.assertFalse(target.exists())
