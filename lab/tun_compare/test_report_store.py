"""Storage compatibility checks without Docker or saved research data."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from report_store import read_bytes, read_report, report_paths


class ReportStoreTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_loose_and_archived_series(self):
        raw = b'{"status":"pass"}'
        file = self.root / 'one-test.json'
        file.write_bytes(raw)
        self.assertEqual(report_paths(self.root, 'one-*.json'), [file])
        self.assertEqual(read_report(file)['status'], 'pass')
        with ZipFile(self.root / 'reports.zip', 'x') as archive:
            archive.writestr(file.name, raw)
            archive.writestr('repeat/one-test.json', b'{}')
            archive.writestr('repeat/one-test.sockets', b'frames')
        with self.assertRaises(ValueError):
            read_report(file)
        with self.assertRaises(ValueError):
            report_paths(self.root, 'one-*.json')
        file.unlink()
        self.assertEqual(report_paths(self.root, 'one-*.json'), [file])
        self.assertEqual(read_report(file)['status'], 'pass')
        self.assertEqual(read_report(self.root / 'repeat' / file.name), {})
        self.assertEqual(read_bytes(self.root / 'repeat/one-test.sockets'), b'frames')
        self.assertFalse((self.root / 'repeat').exists())
        with self.assertRaises(FileNotFoundError):
            read_report(self.root / 'absent.json')
