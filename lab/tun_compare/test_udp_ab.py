"""Offline checks for the two isolated lab variants and their negative controls."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from report_store import read_report
from udp_ab import CASES, compare, pair, validate

DATA = Path(__file__).resolve().parents[2] / 'research/udp-shape-20261207'


class UDPComparisonTests(unittest.TestCase):
    def test_archived_series(self):
        for folder, cases in [(DATA, CASES), (DATA/'resume', ('clean-1','delay')),
                              (DATA/'resume/repeat', ('delay-2','delay-3','loss'))]:
            with self.subTest(folder=folder):
                result = compare(folder, cases)
                self.assertEqual(json.loads(json.dumps(result)), read_report(folder/'summary.json'))
                self.assertEqual(result['controls'], dict(total=42, strict=0, relaxed=0,
                                                         behavior_only=0, bulk_and_echo=0))
                if 'activity' in cases:
                    self.assertNotIn('performance', result['pairs']['activity']['after'])

    def test_incomplete_attempt_excluded(self):
        baseline = read_report(DATA/'resume/repeat/loss-before.json')
        candidate = read_report(DATA/'resume/repeat/loss-after.json')
        candidate['status'] = 'incomplete'
        with self.assertRaisesRegex(ValueError, 'incomplete measurement'):
            pair(baseline, candidate)

    def test_overlapping_load_rejected(self):
        baseline = read_report(DATA/'clean-1-before.json')
        candidate = read_report(DATA/'clean-1-after.json')
        candidate['projects'][0]['sessions'][0]['utc'] = baseline['projects'][0]['sessions'][0]['utc']
        with patch('udp_ab.read_report', side_effect=[baseline, candidate]):
            with self.assertRaisesRegex(ValueError, 'overlapping measurements'):
                compare(DATA, ('clean-1',))

    def test_variable_payload_alone_changes_verdict(self):
        results = compare(DATA, ('clean-1','varied'))['pairs']
        fixed = results['clean-1']
        self.assertTrue(fixed['before']['strict_pair'])
        self.assertFalse(fixed['after']['strict_pair'])
        self.assertFalse(results['varied']['before']['strict_pair'])
        for row in results.values():
            for arm in ('before','after'):
                self.assertTrue(row[arm]['relaxed_pair'])
        report = read_report(DATA/'varied-before.json')
        report['projects'][0]['observation']['udp_sizes'][0] += 1
        with self.assertRaisesRegex(ValueError, 'UDP observation workload'):
            validate(report)

    def test_resumption_changes_setup_but_echo_survives(self):
        row = compare(DATA/'resume', ('clean-1',))['pairs']['clean-1']
        self.assertTrue(row['before']['strict_pair'])
        self.assertFalse(row['after']['relaxed_pair'])
        self.assertFalse(row['after']['behavior_only'])
        self.assertTrue(row['after']['bulk_and_echo'])
        self.assertEqual(row['after']['flows'][2]['consecutive_pairs'], 7)

    def test_both_test_peers_and_same_observer_required(self):
        for folder in (DATA, DATA/'resume'):
            baseline = read_report(folder/'clean-1-before.json')
            candidate = read_report(folder/'clean-1-after.json')
            with self.assertRaisesRegex(ValueError, 'incompatible paired inputs'):
                pair(baseline, baseline)
            candidate['endpoint_rules']='v2'
            with self.assertRaisesRegex(ValueError, 'incompatible paired inputs'):
                pair(baseline, candidate)
            del candidate['endpoint_rules']
            candidate['projects'][0]['lab_udp_verified'].pop()
            with self.assertRaisesRegex(ValueError, 'unverified UDP overlay'):
                pair(baseline, candidate)
            candidate = read_report(folder/'clean-1-after.json')
            candidate['sources']['lab/traffic_detection/endpoints.py'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'incompatible paired inputs'):
                pair(baseline, candidate)
