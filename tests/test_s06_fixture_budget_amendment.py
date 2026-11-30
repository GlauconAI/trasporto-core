"""Explicit newly selected fixture policies; no product/default budget extension."""
import copy
import hashlib
import inspect
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from trasporto import capture, materialize, restore, s06_validation, transport
from trasporto.integrity import SafeError, digest
from s06_fixtures import materialization_fixture, materialization_controls, materialization_backend
import s06_unit_restore_fixtures as unit


class FixtureBudgetAmendment(unittest.TestCase):
    def test_default60_and_explicit120_are_fresh_fully_bound_records(self):
        self.assertIn('total_seconds', inspect.signature(materialization_fixture).parameters,
                      'explicit construction-time fixture selection is not implemented')
        for seconds in (60, 120):
            with self.subTest(seconds=seconds), tempfile.TemporaryDirectory() as tmp:
                kwargs = {} if seconds == 60 else {'total_seconds': seconds}
                f = materialization_fixture(Path(tmp), root_count=2, **kwargs)
                c = materialization_controls(f)
                self.assertEqual(f.capture_policy['budgets']['deadline_seconds'], seconds)
                self.assertEqual(f.restore_plan['inputs']['policy']['budgets']['total_seconds'], seconds)
                self.assertEqual(f.materialization_policy['budgets']['total_seconds'], seconds)
                self.assertEqual(f.machine_profile['budgets']['total_seconds'], seconds)
                self.assertEqual(f.environment.policy['budgets']['total_seconds'], seconds)
                self.assertEqual(f.restore_plan['inputs']['manifest']['capture_set']['document']['provider_policy_digest'], digest(f.capture_policy))
                self.assertEqual(c.grant['plan_digest'], digest(c.plan))
                self.assertEqual(restore.verify_restore_plan(f.restore_plan, trusted_digest=digest(f.restore_plan)), f.restore_plan)

    def _entry_expiry(self, domain):
        """Independently select the stricter input BEFORE its plan is accepted."""
        real_inputs, real_plan = unit.inputs, restore.plan_restore
        def source_inputs(*args, **kwargs):
            p, inv, caps, policy = real_inputs(*args, **kwargs)
            if domain == 'source':
                policy = dict(policy, budgets=dict(policy['budgets'], deadline_seconds=60))
            return p, inv, caps, policy
        def restore_plan(*args, **kwargs):
            if domain == 'raw':
                policy = kwargs['policy']
                kwargs['policy'] = dict(policy, budgets=dict(policy['budgets'], total_seconds=60))
            return real_plan(*args, **kwargs)
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(unit, 'inputs', side_effect=source_inputs), patch.object(restore, 'plan_restore', side_effect=restore_plan):
                f = materialization_fixture(Path(tmp), root_count=2, total_seconds=120)
            if domain == 'target':
                f.materialization_policy = dict(f.materialization_policy, budgets=dict(f.materialization_policy['budgets'], total_seconds=60, command_seconds=60))
            c = materialization_controls(f)
            b = materialization_backend(f, c)
            originals = digest([f.capture_policy, f.restore_plan, c.plan])
            trusted = digest(c.plan)
            clock = [time.monotonic()]
            real_shape, real_hash = capture._shape, hashlib.sha256
            shapes, hashes = [], []
            def shape(*args, **kwargs):
                shapes.append(1)
                result = real_shape(*args, **kwargs)
                if len(shapes) == 1:
                    clock[0] += 61
                return result
            def sha(*args, **kwargs):
                hashes.append(1)
                return real_hash(*args, **kwargs)
            with patch.object(materialize.time, 'monotonic', side_effect=lambda: clock[0]), patch.object(capture, '_shape', side_effect=shape), patch.object(hashlib, 'sha256', side_effect=sha), patch.object(transport, '_metadata', side_effect=AssertionError('late real bulk read')), patch.object(materialize, '_plan_materialization', side_effect=AssertionError('late delegated raw recomputation')):
                with self.assertRaisesRegex(SafeError, 'budget-exceeded'):
                    materialize.materialize_runtime(c.plan, trusted_plan_digest=trusted, evidence=c.evidence, authorization=c.grant, backend=b)
            self.assertEqual(shapes, [1], 'no later recursive validation after expiry')
            self.assertEqual(hashes, [], 'no later real hashes after expiry')
            self.assertEqual(b.calls, [])
            self.assertFalse(b.journal_root.exists())
            self.assertEqual(digest([f.capture_policy, f.restore_plan, c.plan]), originals)

    def test_stricter_source60_is_not_extended_by_raw_and_target120(self):
        self._entry_expiry('source')

    def test_stricter_raw60_is_not_extended_by_source_and_target120(self):
        self._entry_expiry('raw')

    def test_stricter_target60_stops_before_later_work_with_source_and_raw120(self):
        self._entry_expiry('target')

    def test_resource_supervision_keeps_the_stricter_independent_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = materialization_fixture(Path(tmp), root_count=2, total_seconds=120)
            before = digest([f.capture_policy, f.restore_plan, f.materialization_policy])
            for domain in ('source', 'raw', 'target'):
                selected = copy.deepcopy(f.materialization_policy['budgets'])
                source = copy.deepcopy(f.capture_policy)
                raw = copy.deepcopy(f.restore_plan['inputs']['policy']['budgets'])
                strict = source['budgets'] if domain == 'source' else raw if domain == 'raw' else selected
                strict.update(max_memory_bytes=32 * 1024**2, max_scratch_bytes=16 * 1024**2)
                cap = s06_validation._caps(selected, deadline=time.monotonic()+60, capture_policy=source, restore_budget=raw)
                self.assertEqual(cap['max_memory_bytes'], 32 * 1024**2)
                self.assertEqual(cap['max_scratch_bytes'], 16 * 1024**2)
                self.assertEqual(cap['deadline_seconds'], 10)
            self.assertEqual(digest([f.capture_policy, f.restore_plan, f.materialization_policy]), before)
