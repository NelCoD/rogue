from dataclasses import replace
import math
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traffic_detection.classify import Reference, inspect_capture, profile
from traffic_detection.run import DEFAULT_DATA, calibrate, dataset, find_captures
from traffic_detection.runtime import REFERENCE_FILE, annotate, encode_references, published_references, verify_calibration


def capture(size, transport='udp'):
    flow = {'flow_id': 1, 'transport': transport}
    packets = [{**flow, 'direction': 'client_to_server' if i % 2 == 0 else 'server_to_client',
                'ip_bytes': size, 'capture_elapsed_ns': i * 1_000_000} for i in range(8)]
    return {'schema': 'rogue-packet-observation-v1', 'quality': 'no_known_capture_loss',
            'flows': [flow], 'packets': packets}


class PassiveTests(unittest.TestCase):
    def setUp(self):
        self.target = capture(100)
        self.refs = [Reference('udp', 'tunnel', profile(self.target['packets'])),
                     Reference('udp', 'web', profile(capture(1300)['packets']))]

    def test_endpoint_group_and_phase_cannot_exempt_a_flow(self):
        for label in ('rogue', 'xray', 'control'):
            decision, = inspect_capture(dict(self.target, run_id=label, group=label, phase='warm',
                                             port=443, sni='ordinary.invalid'), self.refs)
            self.assertEqual(decision['verdict'], 'possible_tunnel')
            self.assertEqual(decision['udp_handshakes']['status'], 'unavailable')

    def test_ambiguity_missing_class_short_capture_and_loss(self):
        same = Reference('udp', 'web', self.refs[0].profile)
        for data, refs, reason in [
                (self.target, [self.refs[0], same], 'overlapping_reference_classes'),
                (self.target, self.refs[:1], 'missing_reference_class'),
                (dict(self.target, packets=self.target['packets'][:2]), self.refs, 'invalid_or_short_window'),
                (dict(self.target, quality='incomplete'), self.refs, 'incomplete_observation')]:
            decision, = inspect_capture(data, refs)
            self.assertEqual((decision['verdict'], decision['reason']), ('inconclusive', reason))

    def test_structural_evidence_only_affects_its_own_observed_flow(self):
        wire = {'status': 'observed', 'signals': {'wireguard': 'linked_exchange'}}
        self.target['flows'][0]['udp_handshakes'] = wire
        self.target['flows'].append({'flow_id': 2, 'transport': 'udp'})
        self.target['packets'].extend(dict(p, flow_id=2) for p in capture(1300)['packets'])
        first, second = inspect_capture(self.target, self.refs)
        self.assertEqual((first['verdict'], second['verdict']), ('protocol_match', 'web_like'))
        wire['signals']['wireguard'] = 'single_message'
        self.assertEqual(inspect_capture(self.target, [])[0]['verdict'], 'possible_tunnel')
        wire['status'] = 'unavailable'
        self.assertEqual(inspect_capture(self.target, [])[0]['verdict'], 'inconclusive')

    def test_published_model_matches_calibration_repeat(self):
        refs = calibrate(dataset(DEFAULT_DATA))
        verify_calibration(refs)
        self.assertEqual(encode_references(published_references()[0]), REFERENCE_FILE.read_bytes())

    def test_only_a_single_timing_ulp_can_differ(self):
        refs = list(published_references()[0])
        original = refs[0]
        x, y = original.profile.times
        adjacent = math.nextafter(x, math.inf)
        refs[0] = replace(original, profile=replace(original.profile, times=[adjacent, y]))
        self.assertEqual(verify_calibration(refs), 1)
        for bad in (replace(original, profile=replace(original.profile, times=[math.nextafter(adjacent, math.inf), y])),
                    replace(original, kind='unrelated'), replace(original, profile=replace(original.profile, sizes=[]))):
            refs[0] = bad
            with self.assertRaises(ValueError):
                verify_calibration(refs)

    def test_normal_host_annotation_and_replay_keep_both_observation_scopes(self):
        short = capture(1300)
        report = {'cases': [{'capture_raw': annotate(self.target), 'capture': annotate(short)}]}
        self.assertEqual([(k, v['vpn_detection']['flows'][0]['packets']) for k, v in find_captures(report)],
                         [('$.cases[0].capture_raw', 8), ('$.cases[0].capture', 8)])


if __name__ == '__main__':
    unittest.main()
