"""Opt-in installed-wheel identity checks; never an implicit checkout fallback."""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import unittest
import zipfile
from email.parser import BytesParser
from importlib import metadata


@unittest.skipUnless(
    os.environ.get('TRASPORTO_TEST_WHEEL') and os.environ.get('TRASPORTO_TEST_WHEEL_SHA256'),
    'requires an independently selected wheel/hash and isolated installed interpreter',
)
class InstalledDistribution(unittest.TestCase):
    def test_selected_wheel_matches_every_installed_module_and_schema(self):
        import trasporto

        self.assertEqual(sys.flags.isolated, 1, 'invoke the installed interpreter with -I')
        selected = Path(os.environ['TRASPORTO_TEST_WHEEL'])
        self.assertTrue(selected.is_absolute())
        info = selected.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(info.st_nlink, 1)
        self.assertLessEqual(info.st_size, 64 * 1024 * 1024)
        trusted = os.environ['TRASPORTO_TEST_WHEEL_SHA256']
        self.assertRegex(trusted, re.compile(r'\A[0-9a-f]{64}\Z'))
        self.assertEqual(hashlib.sha256(selected.read_bytes()).hexdigest(), trusted)
        package = Path(trasporto.__file__).resolve().parent
        self.assertTrue(package.is_relative_to(Path(sys.prefix).resolve()))
        with zipfile.ZipFile(selected) as wheel:
            names = wheel.namelist()
            self.assertEqual(len(names), len(set(names)))
            package_names = {
                name for name in names
                if name.startswith('trasporto/') and name.endswith(('.py', '.json'))
            }
            self.assertTrue(package_names)
            self.assertTrue({'trasporto/operator.py', 'trasporto/acceptance.py'} <= package_names)
            for name in package_names:
                relative = Path(name).relative_to('trasporto')
                self.assertNotIn('..', relative.parts)
                installed = package / relative
                self.assertFalse(installed.is_symlink())
                self.assertTrue(installed.is_file())
                self.assertEqual(installed.read_bytes(), wheel.read(name), name)
            actual = {
                'trasporto/' + file.relative_to(package).as_posix()
                for file in package.rglob('*')
                if file.is_file() and file.suffix in ('.py', '.json')
            }
            self.assertEqual(actual, package_names)
            descriptors = [name for name in names if name.endswith('.dist-info/METADATA')]
            self.assertEqual(len(descriptors), 1)
            descriptor = BytesParser().parsebytes(wheel.read(descriptors[0]))
            self.assertEqual(descriptor['Name'], 'trasporto-core')
            self.assertEqual(metadata.version('trasporto-core'), descriptor['Version'])
            self.assertEqual(trasporto.__version__, descriptor['Version'])
