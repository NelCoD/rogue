"""Exercise retention exclusively under a temporary directory."""
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import cycle_store as store


class RetentionTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / 'cycles'
        self.root.mkdir()
        self.counter = 0

    def add(self, stage='quick', profile=None, issue=None):
        self.counter += 1
        key = f'20261206T010101{self.counter:06d}Z-0123456789ab'
        meta = dict(id=key,stage=stage,profile=profile,issue=issue,
                    status='failed' if issue else 'pass')
        store.seal(self.root,meta,{'raw.json':b'{"one":1}'})
        return self.root / key

    def test_two_per_scenario_plus_pins_and_calibration(self):
        pinned = self.add('full')
        (pinned/'PIN').touch()
        reference = self.root.parent/'research'/'calibration.json'
        reference.parent.mkdir()
        reference.write_bytes(b'unchanged')
        victims = []
        keep = [pinned]
        for args in [('full',), ('quick',), ('confirm','delay'), ('confirm','loss')]:
            victims.append(self.add(*args))
            keep.extend([self.add(*args),self.add(*args)])
        self.assertCountEqual(store.cleanup(self.root),[f.name for f in victims])
        self.assertTrue(all(f.is_dir() for f in victims))
        store.cleanup(self.root,apply=True)
        self.assertTrue(all(not f.exists() for f in victims))
        self.assertTrue(all((f/'reports.zip').is_file() for f in keep))
        self.assertEqual(reference.read_bytes(),b'unchanged')
        self.assertEqual(store.cleanup(self.root,apply=True),[])

    def test_one_per_issue_until_explicit_resolution(self):
        a = self.add(issue='udp')
        b = self.add(issue='tcp')
        c = self.add('full',issue='udp')
        ok = self.add()
        self.assertEqual(store.cleanup(self.root,apply=True),[a.name])
        self.assertEqual(store.cleanup(self.root,apply=True,resolve='udp'),[c.name])
        self.assertTrue(b.exists() and ok.exists())
        self.assertEqual(store.cleanup(self.root,apply=True,resolve='udp'),[])

    def test_unowned_partial_tampered_and_linked_data_stays(self):
        other = self.add()
        (other/'note.txt').touch()
        part = self.add()
        (part/'reports.zip').rename(part/'reports.part')
        broken = self.add()
        (broken/'reports.zip').write_bytes(b'broken')
        stray = self.root/'report.json'
        stray.write_bytes(b'{}')
        linked = self.add()
        real = store.linked
        self.add()
        self.add()
        with redirect_stderr(StringIO()),patch.object(store,'linked',side_effect=lambda f:f==linked or real(f)):
            self.assertEqual(store.cleanup(self.root,apply=True),[])
        self.assertTrue(all(p.exists() for p in (other,part,broken,stray,linked)))

    def test_bad_names_never_written(self):
        for name in ('../outside.json','file.key','cycle.json',r'..\bad.json'):
            with self.subTest(name=name),self.assertRaises(ValueError):
                store.seal(self.root,dict(id=store.new_id(),stage='quick',profile=None,
                    issue=None,status='pass'),{name:b'{}'})
        self.assertEqual(list(self.root.iterdir()),[])

    def test_exclusive_lock_released_after_exception(self):
        with self.assertRaises(RuntimeError):
            with store.exclusive(self.root):
                raise RuntimeError('test')
        with store.exclusive(self.root):
            self.assertTrue((self.root/'.lock').exists())
