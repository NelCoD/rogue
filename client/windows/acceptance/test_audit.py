"""Synthetic metadata only. These tests exercise the observer, not Windows WFP."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class AuditTest(unittest.TestCase):
    def check_phase(self, phase, rows, expected):
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp, 'synthetic.tsv')
            trace.write_text(''.join('\t'.join(row) + '\n' for row in rows), encoding='ascii')
            result = subprocess.run([
                sys.executable, str(Path(__file__).with_name('audit.py')), str(trace),
                phase, '1', '2', '192.0.2.1', '--canaries', '192.0.2.10',
                '2001:db8::10', '192.0.2.53',
            ], capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, (result.stdout, result.stderr))

    def test_control_requires_all_three_destinations(self):
        positive = [('1', '192.0.2.10', '', '', '41000', '16101'),
                    ('1', '', '2001:0db8::10', '', '41001', '16102'),
                    ('1', '192.0.2.53', '', '', '41002', '53')]
        self.check_phase('control', positive, 0)
        for i in range(len(positive)):
            self.check_phase('control', positive[:i] + positive[i + 1:], 1)
        self.check_phase('control', [
            ('1', '192.0.2.90', '', '', '41000', '16101'),
            ('1', '', '2001:db8::90', '', '41001', '16102'),
            ('1', '192.0.2.99', '', '53', '', ''),
        ], 1)

    def test_protected_intervals(self):
        outer = ('1', '192.0.2.1', '', '4433', '', '')
        dhcp = ('1', '255.255.255.255', '', '', '68', '67')
        self.check_phase('connected', [outer, dhcp], 0)
        self.check_phase('connected', [dhcp], 1)
        self.check_phase('interrupted', [dhcp], 0)
        for direct in [('1', '192.0.2.9', '', '443', '', ''),
                       ('1', '', '2001:db8::9', '', '42000', '80'),
                       ('1', '192.0.2.53', '', '', '42001', '53')]:
            self.check_phase('connected', [outer, direct], 1)
            self.check_phase('interrupted', [direct], 1)


if __name__ == '__main__':
    unittest.main()
