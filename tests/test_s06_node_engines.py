import unittest
from trasporto.environment import _engines
class ExactInstalledEngines(unittest.TestCase):
 def test_actual_selected_release_major_upper_bound(self):
  expression='>=24.16.0 <25 || >=26.1.0'
  for version,accepted in [('24.16.0',True),('24.15.9',False),('25.0.0',False),('26.1.0',True),('26.12.1',True)]:
   with self.subTest(version=version):self.assertEqual(_engines(version,expression),accepted)

 def test_unsupported_or_prerelease_grammar_never_widens(self):
  from trasporto.integrity import SafeError
  for expression in ('', '*', 'latest', '<=25', '>=24.16', '>=26.1.0-beta.1', '>=26.1.0 && <27', '<25;run', '26.x'):
   with self.subTest(expression=expression):self.assertFalse(_engines('26.12.1',expression))
  with self.assertRaises(SafeError):_engines('26.12.1-beta.1','>=26.1.0')
