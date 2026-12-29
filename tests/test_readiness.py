import unittest
import tempfile
import json
import contextlib
import io
from pathlib import Path
from trasporto.readiness import example, review, FLAGS, PHASES
from trasporto.integrity import SafeError
from trasporto.cli import main


class Handoff(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root / 'volume (copy)'
        self.path.mkdir()
        self.d = example() | dict.fromkeys(FLAGS, True)
        self.d.update(snapshot_sha256='a'*64, restored_sha256='a'*64,
                      required_paths=[str(self.path)])

    def test_order(self):
        for phase in PHASES:
            live = phase in ('accept', 'retire')
            d = self.d | dict(target_running=live, source_stopped=phase != 'prepare')
            self.assertEqual(review(d, phase)['blockers'], [])
            self.assertIn('target_state', review(d | dict(target_running=not live), phase)['blockers'])
            if phase != 'prepare':
                self.assertIn('source_stopped', review(d | dict(source_stopped=False), phase)['blockers'])

    def test_individual_gates(self):
        for key in FLAGS:
            self.assertTrue(review(self.d | {key:False}, 'retire')['blocker_count'], key)
            with self.assertRaises(SafeError):
                review(self.d | {key:1}, 'retire')
        for delta in [dict(restored_sha256='b'*64), dict(required_paths=[]),
                      dict(mounts=[str(self.path)]), dict(required_paths=['relative'])]:
            self.assertTrue(review(self.d | delta, 'retire')['blocker_count'])

    def test_links_and_missing(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.path)
        self.d['required_paths'] = [str(alias), str(self.root/'missing')]
        self.assertEqual(review(self.d, 'retire')['blockers'], ['required_paths[0]', 'required_paths[1]'])

    def test_cli(self):
        p = self.root/'input.json'
        cmd = ['check-handoff','--phase','retire','--evidence',str(p),'--json']
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            for obj, code in [(self.d,0), (example(),2), ({},2), (self.d | {'extra':1},2)]:
                p.write_text(json.dumps(obj))
                self.assertEqual(main(cmd), code)
            p.write_text('{"a":1,"a":2}')
            self.assertEqual(main(cmd), 2)
            self.assertNotIn(str(self.path), out.getvalue())
