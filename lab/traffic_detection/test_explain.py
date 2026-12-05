from pathlib import Path
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traffic_detection.explain import DEFAULT_DATA, LAB, analyze, closest


class ExplanationTests(unittest.TestCase):
    def test_omitting_a_family_repeats_nearest_search_and_rescales(self):
        def terms(size, time):
            return {'packet_1': ('packet_sizes', .65, size), 'gap': ('timing', .35, time)}
        pairs = [('tunnel', 'first', .175, terms(0, .5)),
                 ('tunnel', 'second', .325, terms(.5, 0))]
        self.assertEqual(closest(pairs)['tunnel'][:2], (.175, 'first'))
        self.assertEqual(closest(pairs, 'packet_sizes')['tunnel'][:2], (0., 'second'))
        self.assertEqual(closest(pairs, 'packet_1')['tunnel'][:2], (0., 'second'))

    def test_exact_contributions_and_ineligible_session(self):
        original = LAB.parent/'research'/'dpi-cycle-20261205'/'held-out.json'
        report = analyze(DEFAULT_DATA, original)
        self.assertEqual(len(report['sessions']), 24)
        for row in report['sessions']:
            if 'baseline' not in row:
                self.assertEqual((row['group'], row['phase'], row['load']), ('xray', 'warm', 'short'))
                continue
            distance = row['baseline']
            for kind, terms in row['weighted_distance_to_reference'].items():
                self.assertAlmostEqual(sum(terms.values()), distance['d_' + kind], places=7)
            for terms in row['web_minus_tunnel'].values():
                self.assertAlmostEqual(sum(terms.values()), distance['d_web'] - distance['d_tunnel'], places=7)


if __name__ == '__main__':
    unittest.main()
