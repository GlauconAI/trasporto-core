import errno
import unittest
import unicodedata
from pathlib import Path
from unittest.mock import patch
from support import Fixture

class PhysicalPaths(Fixture,unittest.TestCase):
    def test_double_root_separator_is_rejected_before_use(self):
        from trasporto.integrity import safe_path,overlaps
        live=self.root/'live';live.mkdir()
        alias=Path('/'+str(live))
        self.assertTrue(alias.samefile(live))
        with self.assertRaises(ValueError):safe_path(alias/'new')
        with self.assertRaises(ValueError):overlaps(alias/'new',live)
    def test_missing_suffixes_use_portable_alias_prefixes(self):
        from trasporto.integrity import overlaps
        left=self.root/'future Café'
        right=self.root/unicodedata.normalize('NFD','FUTURE CAFÉ')/'not-yet-created'
        self.assertTrue(overlaps(left,right))
        self.assertFalse(overlaps(left,self.root/'other'/'new'))
    def test_real_case_alias_existing_anchor_and_missing_descendant(self):
        from trasporto.integrity import overlaps
        live=self.root/'mixed-case';live.mkdir()
        alias=self.root/'MIXED-CASE'
        if not alias.exists() or not alias.samefile(live):self.skipTest('case-sensitive filesystem')
        self.assertTrue(overlaps(live,alias/'missing'/'child'))
    def test_real_unicode_alias_existing_anchor_and_missing_descendant(self):
        from trasporto.integrity import overlaps
        live=self.root/'café';live.mkdir()
        alias=self.root/unicodedata.normalize('NFD','café')
        if not alias.exists() or not alias.samefile(live):self.skipTest('normalization-sensitive filesystem')
        self.assertTrue(overlaps(live,alias/'missing'/'child'))
    def test_unknown_ancestor_inspection_errors_fail_closed(self):
        from trasporto.integrity import overlaps,safe_path
        original=Path.lstat
        blocked=self.root/'unknown'
        def inspected(path,*args,**kwargs):
            if path==blocked:raise PermissionError(errno.EACCES,'synthetic inspection denial')
            return original(path,*args,**kwargs)
        with patch.object(Path,'lstat',inspected):
            with self.assertRaises(ValueError):safe_path(blocked/'child')
            with self.assertRaises(ValueError):overlaps(blocked/'child',self.root/'other')
    def test_existing_file_aliases_match_by_identity_not_spelling(self):
        import os
        from trasporto.integrity import overlaps
        original=self.root/'original';original.write_text('synthetic')
        alias=self.root/'unrelated-name';os.link(original,alias)
        self.assertTrue(alias.samefile(original))
        self.assertTrue(overlaps(original,alias))
    def test_positive_containment_needs_identity_or_exact_missing_suffix(self):
        from trasporto.integrity import contains
        parent=self.root/'MissingStage'
        self.assertTrue(contains(parent,parent/'child',strict=True))
        self.assertFalse(contains(parent,self.root/'missingstage'/'child',strict=True))
