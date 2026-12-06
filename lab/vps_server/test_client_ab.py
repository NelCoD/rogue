"""Exercise the offline audit against archived captures, without Docker or private keys."""
from copy import deepcopy
import gzip
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'lab'))
from vps_server import client_ab


class ClientAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = ROOT/'research/tspu-20261206/tun/project-1.json'
        cls.report = client_ab.replay(source)
        cls.data = json.loads(gzip.decompress(source.with_suffix('.packets.json.gz').read_bytes()))

    def test_refuses_drops_and_changed_classifier_decisions(self):
        for mode in ('loss', 'verdict'):
            data = deepcopy(self.data)
            if mode == 'loss':
                data['sessions']['kernel']['drops'] = 1
            else:
                data['https']['vpn_detection']['flows'][0]['verdict'] = 'changed'
            with self.assertRaises(ValueError):
                client_ab.verify(deepcopy(self.report), data)

    def test_refuses_wrong_order_bad_duration_or_failed_control(self):
        for mode in ('order', 'time', 'control'):
            report = deepcopy(self.report)
            if mode == 'order':
                report['sessions'].reverse()
            elif mode == 'time':
                report['sessions'][0]['times_ns']['tcp4_24'] = 10**18
            else:
                report['https'][0]['outcome'] = 'timeout'
            with self.assertRaises(ValueError):
                client_ab.verify(report, deepcopy(self.data))

    def test_balanced_pairs_and_no_pseudoreplication(self):
        order = client_ab.plan(42)
        self.assertEqual([arm for _,arm in order[::2]].count('before'), 2)
        with self.assertRaises(ValueError):
            client_ab.summarize([self.report, self.report])
        with self.assertRaises(ValueError):
            client_ab.summarize([self.report, dict(self.report, project='another', image='other')])
