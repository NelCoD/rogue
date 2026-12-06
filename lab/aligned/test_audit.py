import hashlib
from pathlib import Path
import tempfile
import unittest

from audit import samples_match, source_matches, verify_sources


class AuditTests(unittest.TestCase):
    def test_crlf_checkout_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'runner.py'
            expected = hashlib.sha256(b'a\nb\n').hexdigest()
            path.write_bytes(b'a\r\nb\r\n')
            self.assertTrue(source_matches(path, expected))
            path.write_bytes(b'a \r\nb\r\n')
            self.assertFalse(source_matches(path, expected))

    def test_sample_relocation_preserves_relative_report_and_measurements(self):
        root = Path('/relocated/data')
        reports = ['xray-1.json', 'tunnels/01.json', 'tunnels-extra/01.json']
        current = [dict(source=str(root / report), size=i) for i, report in enumerate(reports)]
        stored = [dict(source=str(prefix / report), size=i) for i, (report, prefix) in
                  enumerate(zip(reports, [Path('research/original'), Path('/old/data'), Path('/old/data')]))]
        self.assertTrue(samples_match(current, stored, root))
        for changes in ({'source': '/old/data/tunnels/01.json'},
                        {'source': '/other/data/tunnels-extra/01.json'}, {'size': 99}):
            changed = [*stored[:-1], {**stored[-1], **changes}]
            self.assertFalse(samples_match(current, changed, root))

    def test_archived_source_must_match_recorded_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'source.py'; path.write_text('original')
            expected=hashlib.sha256(b'original').hexdigest()
            errors=[]; verify_sources({'aligned/source.py':expected},{'aligned/source.py':path},errors,'run')
            self.assertEqual(errors,[])
            path.write_text('changed')
            verify_sources({'aligned/source.py':expected},{'aligned/source.py':path},errors,'run')
            self.assertEqual(errors,['run: source mismatch aligned/source.py'])


if __name__=='__main__': unittest.main()
