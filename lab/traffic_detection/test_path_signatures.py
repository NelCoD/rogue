from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traffic_detection import path_probe, prefixes


def sample():
    def packet(value, syn=False):
        return dict(flow_id=1, ip_bytes=abs(value),
                    direction='client_to_server' if value > 0 else 'server_to_client',
                    tcp_flags=dict(syn=syn, ack=not syn or value < 0, fin=False, rst=False))
    return dict(flows=[dict(flow_id=1, transport='tcp')], quality='no_known_capture_loss',
                drain_complete=True, kernel={'drops': 0}, packets=[
                    packet(60, True), packet(-60, True), packet(52),
                    packet(700), packet(-1500), packet(-52), packet(120), packet(-300)])


class SignatureTests(unittest.TestCase):
    def test_signed_start_and_partial_observations(self):
        cap = sample()
        self.assertEqual(prefixes.starts(cap), {1: (700, -1500, 120, -300)})
        for changes in [dict(quality='incomplete'), dict(drain_complete=False), dict(kernel={'drops': 1}),
                        dict(phase_check='unknown'), dict(packets=cap['packets'][1:]),
                        dict(packets=cap['packets'][:-1])]:
            self.assertEqual(prefixes.starts(dict(cap, **changes)), {1: None})
        cap['packets'][3]['tcp_flags']['rst'] = True
        self.assertIsNone(prefixes.starts(cap)[1])

    def test_server_projection_is_distinct_from_complete_signature(self):
        ref = (700, -1500, 120, -300)
        rows = [ref, (710, -1500, 120, -300), (700, -1500, 120, -420), None]
        result = prefixes.compare([ref], {'target': rows})['groups']['target']
        self.assertEqual(result, dict(total=4, unknown=1, exact=1, unique=3, first_three=2,
                                      two_server_sizes=2, server_pairs=2))
        with self.assertRaises(ValueError):
            prefixes.compare([None], {})

    def test_delivery_diagnosis_uses_controls_and_stage_not_a_byte_threshold(self):
        ok = dict(stage='body', outcome='complete', verified_bytes=len(path_probe.BODY))
        for size in (1, 16384, 45562):
            blocked = dict(stage='body', outcome='timeout', verified_bytes=size)
            self.assertEqual(path_probe.diagnose(blocked, ok, ok), 'body_stall')
            self.assertEqual(path_probe.diagnose(blocked, None, ok), 'inconclusive')
            self.assertEqual(path_probe.diagnose(blocked, ok, blocked), 'inconclusive')
            self.assertEqual(path_probe.diagnose(dict(blocked, outcome='early_eof'), ok, ok), 'early_eof')
        tls = dict(stage='tls', outcome='timeout', verified_bytes=0)
        self.assertEqual(path_probe.diagnose(tls, ok, ok), 'tls_timeout')
        with self.assertRaises(ValueError):
            path_probe.check([ok] * len(path_probe.PLAN))
