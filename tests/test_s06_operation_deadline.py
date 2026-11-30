"""Real raw-record/strict-validation/hash deadlines; no fake hash or clock."""
import copy
import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from trasporto import environment, materialize, relocation, restore
from trasporto.integrity import SafeError, digest
from s06_fixtures import (relocation_fixture, environment_fixture,
                          materialization_fixture, materialization_controls,
                          materialization_backend)


class OperationDeadlines(unittest.TestCase):
    def simple(self):
        root = Path(tempfile.mkdtemp(prefix='s6-clock-'))
        root.chmod(0o700)
        f = relocation_fixture(root)
        x = environment_fixture(f)
        return f, x

    def operations(self, name):
        f, x = self.simple()
        f.machine_profile['budgets'].update(total_seconds=1, command_seconds=1)
        x.policy['budgets'].update(total_seconds=1, command_seconds=1)
        if name == 'relocation':
            return lambda: relocation.plan_relocation(f.documents, f.rules, machine_profile=f.machine_profile)
        if name == 'compare':
            return lambda: environment.compare_environment(x.source, x.target, policy=x.policy)
        if name == 'rebuild':
            comparison = environment.compare_environment(x.source, x.target, policy=x.policy)
            return lambda: environment.plan_environment_rebuild(comparison, machine_profile=f.machine_profile, policy=x.policy)
        probe = environment.EnvironmentProbe(reader=lambda _: copy.deepcopy(x.target), selected_raw_digests=[digest(x.target)], capture_context=f.context, capture_policy=f.capture_policy, host_identity_digest=x.target['host_identity_digest'], scope='fixture')
        return lambda: environment.capture_environment(x.selection, probe=probe, binding=f.machine_profile['binding_refs'], policy=x.policy)

    def material(self):
        root = Path(tempfile.mkdtemp(prefix='s6-clock-material-'))
        root.chmod(0o700)
        f = materialization_fixture(root, root_count=1, external_links=True)
        f.materialization_policy['budgets'].update(total_seconds=1, command_seconds=1)
        return f

    def expire(self, call, *, scalar=False, codec=False, index=1, phase=None):
        """Delay a real operation AFTER its result exists, then forbid later work."""
        real_hash, real_shape = hashlib.sha256, relocation.capture._shape
        real_encode = json.JSONEncoder.iterencode
        started = time.monotonic()
        hashes, shapes, selected = [], [], [0]
        def sha(*a, **kw):
            if phase is None or phase[0]:
                hashes.append(time.monotonic() - started)
                if not scalar and not codec:
                    selected[0] += 1
                    result = real_hash(*a, **kw)
                    if selected[0] == index:
                        time.sleep(1.10)
                    return result
            return real_hash(*a, **kw)
        def shape(*a, **kw):
            shapes.append(time.monotonic() - started)
            result = real_shape(*a, **kw)
            if scalar:
                selected[0] += 1
                if selected[0] == index:
                    time.sleep(1.10)
            return result
        def encode(encoder, *a, **kw):
            for chunk in real_encode(encoder, *a, **kw):
                if codec:
                    selected[0] += 1
                    if selected[0] == index:
                        time.sleep(1.10)
                yield chunk
        error = None
        with patch.object(hashlib, 'sha256', side_effect=sha), patch.object(relocation.capture, '_shape', side_effect=shape), patch.object(json.JSONEncoder, 'iterencode', encode):
            try:
                call()
            except SafeError as exc:
                error = str(exc)
        self.assertGreaterEqual(selected[0], index, 'fault must reach a real operation')
        self.assertEqual(error, 'budget-exceeded')
        self.assertEqual(sum(t >= 1 for t in hashes), 0, 'new real hashes after expiry')
        self.assertEqual(sum(t >= 1 for t in shapes), 0, 'new recursive scalar validations after expiry')

    def test_relocation_first_real_hash(self): self.expire(self.operations('relocation'))
    def test_compare_first_real_hash(self): self.expire(self.operations('compare'))
    def test_rebuild_first_real_hash(self): self.expire(self.operations('rebuild'))
    def test_capture_earliest_scalar_validation(self): self.expire(self.operations('capture'), scalar=True)
    def test_relocation_earliest_scalar_validation(self): self.expire(self.operations('relocation'), scalar=True)
    def test_compare_earliest_scalar_validation(self): self.expire(self.operations('compare'), scalar=True)
    def test_rebuild_earliest_scalar_validation(self): self.expire(self.operations('rebuild'), scalar=True)

    def test_materialization_first_real_hash(self):
        f = self.material()
        self.expire(lambda: materialize.plan_materialization(f.restored, f.publications, inventory=f.old_inventory, policy=f.materialization_policy))

    def test_materialization_earliest_scalar_validation(self):
        f = self.material()
        self.expire(lambda: materialize.plan_materialization(f.restored, f.publications, inventory=f.old_inventory, policy=f.materialization_policy), scalar=True)

    def test_runtime_delegated_raw_restore_hash(self):
        f = self.material()
        c = materialization_controls(f)
        b = materialization_backend(f, c)
        accepted = digest(c.plan)
        real = restore.verify_restore_plan
        phase = [False]
        def verify(*a, **kw):
            phase[0] = True
            try: return real(*a, **kw)
            finally: phase[0] = False
        with patch.object(restore, 'verify_restore_plan', side_effect=verify):
            self.expire(lambda: materialize.materialize_runtime(c.plan, trusted_plan_digest=accepted, evidence=c.evidence, authorization=c.grant, backend=b), phase=phase)
        self.assertFalse(b.journal_root.exists())
        self.assertEqual(b.calls, [])

    def test_capture_first_hash_negative_control(self): self.expire(self.operations('capture'))
    def test_relocation_first_real_codec(self): self.expire(self.operations('relocation'), codec=True)
    def test_compare_first_real_codec(self): self.expire(self.operations('compare'), codec=True)
    def test_rebuild_first_real_codec(self): self.expire(self.operations('rebuild'), codec=True)

    def test_owned_copy_real_write_expiry_starts_no_next_read(self):
        from trasporto.transport import OwnedTree
        root = Path(tempfile.mkdtemp(prefix='s6-copy-clock-'))
        root.chmod(0o700)
        source = root / 'source'
        payload = b'x' * 190000
        source.write_bytes(payload)
        tree = OwnedTree(root)
        real_open = os.fdopen
        written, late_reads = [False], []
        started = time.monotonic()
        class Stream:
            def __init__(self, stream, mode): self.stream, self.mode = stream, mode
            def __getattr__(self, name): return getattr(self.stream, name)
            def __enter__(self): self.stream.__enter__(); return self
            def __exit__(self, *args): return self.stream.__exit__(*args)
            def write(self, data):
                result = self.stream.write(data)
                if self.mode == 'wb' and not written[0]:
                    written[0] = True
                    time.sleep(1.10)
                return result
            def read(self, *args):
                if written[0] and time.monotonic() - started >= 1:
                    late_reads.append(True)
                return self.stream.read(*args)
        def opened(fd, mode, *a, **kw): return Stream(real_open(fd, mode, *a, **kw), mode)
        with patch.object(os, 'fdopen', side_effect=opened), self.assertRaises(SafeError):
            tree.copy_file('output', source, limit=len(payload), deadline=started + 1)
        self.assertTrue(written[0])
        self.assertEqual(late_reads, [])
        self.assertEqual(source.read_bytes(), payload)

    def late(self, name):
        call = self.operations(name)
        real = hashlib.sha256
        count = [0]
        def sha(*a, **kw): count[0] += 1; return real(*a, **kw)
        with patch.object(hashlib, 'sha256', side_effect=sha): call()
        self.assertGreater(count[0], 2)
        self.expire(call, index=count[0])

    def test_relocation_late_output_hash(self): self.late('relocation')
    def test_compare_late_output_hash(self): self.late('compare')
    def test_rebuild_late_output_hash(self): self.late('rebuild')

    def test_rebuild_stricter_machine_profile_not_policy(self):
        f, x = self.simple()
        comparison = environment.compare_environment(x.source, x.target, policy=x.policy)
        self.assertEqual(x.policy['budgets']['total_seconds'], 60)
        f.machine_profile['budgets'].update(total_seconds=1, command_seconds=1)
        self.expire(lambda: environment.plan_environment_rebuild(comparison, machine_profile=f.machine_profile, policy=x.policy))

    def test_invalid_scalar_caps_refuse_before_recursive_validation(self):
        for value in (True, None, 0, -1, float('inf'), '1'):
            with self.subTest(value=value):
                f, x = self.simple()
                x.policy['budgets']['total_seconds'] = value
                calls = []
                real = relocation.capture._shape
                def shape(*a, **kw): calls.append(True); return real(*a, **kw)
                with patch.object(relocation.capture, '_shape', side_effect=shape), self.assertRaises(SafeError):
                    environment.compare_environment(x.source, x.target, policy=x.policy)
                self.assertEqual(calls, [])
