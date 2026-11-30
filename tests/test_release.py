import hashlib
import json
import shutil
import subprocess
import unittest
from pathlib import Path
from support import Fixture

class Release(Fixture,unittest.TestCase):
    def repo(self):
        p=self.root/'public-repository';p.mkdir()
        subprocess.run(['git','init','-q',str(p)],check=True,capture_output=True)
        (p/'README.md').write_text('Generic offline alpha\n')
        subprocess.run(['git','-C',str(p),'add','README.md'],check=True)
        return p
    def add(self,repo,path,data):
        p=repo/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(data)
        subprocess.run(['git','-C',str(repo),'add','-f',path],check=True)
    def test_tracked_allowlist_only_deterministic_manifest_and_private_fresh_export(self):
        from trasporto.release import check_release
        repo=self.repo();(repo/'untracked.txt').write_text('not exported')
        a=check_release(repo);b=check_release(repo)
        self.assertEqual(a['manifest'],b['manifest']);self.assertEqual(a['digest'],b['digest'])
        output=self.root/'export';report=check_release(repo,output=output)
        self.assertEqual((output/'README.md').read_text(),'Generic offline alpha\n')
        self.assertFalse((output/'.git').exists());self.assertFalse((output/'untracked.txt').exists())
        self.assertEqual(output.stat().st_mode&0o777,0o700)
        self.assertIn('not exhaustive',report['notice'])
        with self.assertRaises(ValueError):check_release(repo,output=output)
    def test_runtime_database_archive_credentials_unknown_paths_rejected(self):
        from trasporto.release import check_release
        repo=self.repo()
        for path in ('runtime/state.json','state.sqlite','archive.tar','credentials.json','private/notes.md','unexpected.txt','.git/config'):
            if path.startswith('.git'):continue
            self.add(repo,path,'generated bad fixture')
            with self.subTest(path=path),self.assertRaises(ValueError):check_release(repo)
            subprocess.run(['git','-C',str(repo),'rm','-f','--cached',path],check=True,capture_output=True)
            (repo/path).unlink()
    def test_content_secrets_personal_paths_identifiers_and_symlinks_rejected(self):
        from trasporto.release import check_release
        repo=self.repo()
        content=['sk-'+'x'*30, '/Use'+'rs/example-person/private/file',
                 '-----BEGIN '+'PRIVATE KEY-----', 'password = '+'"'+'test-secret-value'+'"',
                 'private-fleet-marker','AGE-'+'SECRET-KEY-1'+'Q'*58]
        for text in content:
            self.add(repo,'README.md',text)
            with self.subTest(text=text[:8]),self.assertRaises(ValueError):check_release(repo,forbidden_terms=['private-fleet-marker'])
        self.add(repo,'README.md','clean')
        (repo/'README.md').unlink();(repo/'README.md').symlink_to(self.root/'outside')
        with self.assertRaises(ValueError):check_release(repo)
    def test_export_cannot_be_inside_repository_and_dirty_bytes_are_scanned(self):
        from trasporto.release import check_release
        repo=self.repo()
        with self.assertRaises(ValueError):check_release(repo,output=repo/'export')
        (repo/'README.md').write_text('sk-'+'y'*30)
        with self.assertRaises(ValueError):check_release(repo)
    def test_release_export_refuses_physical_repository_alias(self):
        from trasporto.release import check_release
        repo=self.repo()
        aliases=(Path('/'+str(repo)),repo.with_name('PUBLIC-REPOSITORY'))
        for alias in aliases:
            with self.subTest(alias=alias.name),self.assertRaises(ValueError):check_release(repo,output=alias/'export')
            with self.subTest(boundary='no-publication',alias=alias.name):self.assertFalse((repo/'export').exists())
            if (repo/'export').exists():shutil.rmtree(repo/'export')

    def test_exact_reviewed_data_plane_docs_allowed_only(self):
        from trasporto.release import check_release,_allowed
        self.assertTrue(_allowed('docs/data-plane-specification.md'),'reviewed data-plane docs are missing')
        repo=self.repo()
        for name in ('docs/data-plane-specification.md','docs/data-plane-plan.md'):
            self.add(repo,name,'Generic reviewed data-plane contract\n')
        self.assertTrue(check_release(repo)['checked'])
        self.add(repo,'docs/data-plane-private.md','Not approved')
        with self.assertRaises(ValueError):check_release(repo)

    def test_exact_reviewed_authority_docs_allowed_only(self):
        from trasporto.release import check_release,_allowed
        for name in ('docs/authority-specification.md','docs/authority-plan.md'):
            self.assertTrue(_allowed(name),'reviewed authority docs are missing')
        repo=self.repo()
        for name in ('docs/authority-specification.md','docs/authority-plan.md'):
            self.add(repo,name,'Generic reviewed authority contract\n')
        self.assertTrue(check_release(repo)['checked'])
        self.add(repo,'docs/authority-private.md','Not approved')
        with self.assertRaises(ValueError):check_release(repo)

    def test_exact_reviewed_store_docs_allowed_only(self):
        from trasporto.release import check_release,_allowed
        repo=self.repo()
        for name in ('docs/authority-store-specification.md','docs/authority-store-plan.md'):
            self.assertTrue(_allowed(name),'reviewed store doc missing from exact allowlist')
            self.add(repo,name,'Generic reviewed local store contract\n')
        self.assertTrue(check_release(repo)['checked'])
        self.add(repo,'docs/authority-store-private.md','Not reviewed')
        with self.assertRaises(ValueError):check_release(repo)

    def test_exact_reviewed_guard_docs_allowed_only(self):
        from trasporto.release import check_release,_allowed
        repo=self.repo()
        for name in ('docs/guard-specification.md','docs/guard-plan.md'):
            self.assertTrue(_allowed(name),'reviewed guard doc missing')
            self.add(repo,name,'Generic reviewed shadow guard contract\n')
        self.assertTrue(check_release(repo)['checked'])
        self.add(repo,'docs/guard-private.md','Not reviewed')
        with self.assertRaises(ValueError):check_release(repo)

class CaptureReleaseAllowlist(unittest.TestCase):
    def test_only_exact_capture_documents_and_schemas_are_publishable(self):
        from trasporto.release import _allowed
        names=['capture-common','capture-plan','capture-policy','capture-profile','capture-set','coverage-report','layer-manifest','native-generation','native-verification','quarantine-projection-verification','quarantine-projection','quarantine-target-proof','source-inventory']
        for name in names:self.assertTrue(_allowed('src/trasporto/schemas/'+name+'.schema.json'),name)
        for name in ['docs/capture-specification.md','docs/capture-plan.md']:self.assertTrue(_allowed(name),name)
        for name in ['src/trasporto/schemas/private.json','docs/schemas/private.json','src/trasporto/private.json']:self.assertFalse(_allowed(name),name)

class CandidateDocumentationAllowlist(unittest.TestCase):
    def test_only_explicit_candidate_guides_are_allowed(self):
        from trasporto.release import _allowed
        for name in ('compatibility', 'operator-guide', 'requirements-coverage', 'release-guide'):
            self.assertTrue(_allowed('docs/' + name + '.md'))
        for name in ('private-policy', 'operation-receipt', 'release-evidence'):
            self.assertFalse(_allowed('docs/' + name + '.md'))
