"""Run the complete offline suite with a physical temporary namespace.

This normalizes the test environment, never paths supplied to production APIs.
All discovered tests remain selected, including unsupported-capability refusals.
"""
import argparse
import os
from pathlib import Path
import sys
import tempfile
import unittest


def configure_tempdir(root=None):
    selected=Path(tempfile.gettempdir() if root is None else root).resolve(strict=True)
    if not selected.is_dir():raise RuntimeError('test temporary root must be a directory')
    tempfile.tempdir=str(selected)
    return selected


def require_child_retention():
    constants=('WNOWAIT','WEXITED','WNOHANG','P_PID','CLD_EXITED','CLD_KILLED','CLD_DUMPED','getpgid','getsid')
    if not callable(getattr(os,'waitid',None)) or not all(hasattr(os,key) for key in constants):
        raise RuntimeError('os.waitid/WNOWAIT required for full process tests; macOS requires Python 3.13 or newer')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pattern',default='test*.py')
    args=parser.parse_args()
    require_child_retention()
    temporary=configure_tempdir()
    os.environ['TMPDIR']=str(temporary)
    tests=Path(__file__).resolve().parent
    # Explicitly choose this checkout; this is a source suite, not wheel evidence.
    sys.path.insert(0,str(tests.parent/'src'))
    print(f'Python {sys.version.split()[0]}; temp root: {temporary}; waitid/WNOWAIT available',flush=True)
    suite=unittest.defaultTestLoader.discover(str(tests),pattern=args.pattern)
    if not suite.countTestCases():raise RuntimeError('offline suite must not be empty')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__=='__main__':raise SystemExit(main())
