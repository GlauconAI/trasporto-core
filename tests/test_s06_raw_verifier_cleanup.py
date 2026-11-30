"""Real complete raw verification preserves refusal and uncertain retention."""
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from trasporto import capture_backends, restore, transport
from trasporto.integrity import SafeError, digest
from s06_fixtures import materialization_fixture


class RawVerifierCleanup(unittest.TestCase):
    def _run(self, *, expired=False, unknown=False, outer_budget=False):
        with tempfile.TemporaryDirectory() as tmp:
            f = materialization_fixture(Path(tmp))
            trusted = digest(f.restore_plan)
            deadline = time.monotonic() + (3 if expired else 10)
            real_run = capture_backends.run_bounded
            seen = []

            def run(*args, **kwargs):
                result = real_run(*args, **kwargs)
                tree = kwargs['owned_ledger']
                output = json.loads(Path(args[1]).read_text())
                self.assertIs(output['ok'], True)
                self.assertEqual(output['plan_digest'], trusted)
                seen.append(tree)
                if unknown:
                    with (tree.root / 'unknown-retained').open('xb') as stream:
                        stream.write(b'fixture-unknown-sentinel')
                if expired:
                    time.sleep(max(0, deadline - time.monotonic()) + .03)
                return result

            def verify():
                with patch.object(capture_backends, 'run_bounded', side_effect=run):
                    return restore.verify_restore_plan(
                        f.restore_plan, trusted_digest=trusted, _deadline=deadline,
                        _supervisor_budgets=f.materialization_policy['budgets'],
                        _capture_policy=f.capture_policy)

            result = error = None
            try:
                if outer_budget:
                    try:
                        raise SafeError('budget-exceeded')
                    except SafeError:
                        result = verify()
                else:
                    result = verify()
            except SafeError as exc:
                error = exc
            self.assertEqual(len(seen), 1, 'actual complete fixed worker returned/reaped')
            tree = seen[0]
            if expired or unknown:
                self.assertTrue(tree.root.is_dir())
                for path, identity in tree.entries.items():
                    self.assertEqual(transport.OwnedTree.identity(path), identity)
                self.assertEqual(len(tree.entries), 3)
                self.assertEqual(len(list(tree.root.iterdir())), 3 if unknown else 2)
                if unknown:
                    self.assertEqual((tree.root / 'unknown-retained').read_bytes(),
                                     b'fixture-unknown-sentinel')
            else:
                self.assertFalse(tree.root.exists())
                self.assertEqual(result, f.restore_plan)
            return error

    def test_expired_known_owned_tree_preserves_primary_and_unknown(self):
        error = self._run(expired=True)
        self.assertEqual(str(error), 'budget-exceeded;cleanup-unknown;owned-retained')
        self.assertEqual(str(error.__cause__), 'cleanup-unknown')

    def test_expired_unknown_sentinel_is_retained_with_both_facts(self):
        error = self._run(expired=True, unknown=True)
        self.assertEqual(str(error), 'budget-exceeded;cleanup-unknown;owned-retained')
        self.assertEqual(str(error.__cause__), 'cleanup-unknown')

    def test_normal_real_full_verification_cleans_only_complete_known_tree(self):
        self.assertIsNone(self._run())

    def test_no_primary_cleanup_unknown_is_not_an_outer_callers_budget(self):
        error = self._run(unknown=True, outer_budget=True)
        self.assertEqual(str(error), 'cleanup-unknown')

