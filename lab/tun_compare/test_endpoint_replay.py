"""Offline regression on the December 7 captures, including primed mTLS polling."""
from copy import deepcopy
from pathlib import Path
import unittest

from report_store import read_report
from run import validate
from traffic_detection.endpoints import _paired, _tcp_shape, unpack
from workload import LEFT

DATA = Path(__file__).resolve().parents[2] / 'research/observer-20261207'


class EndpointReplayTests(unittest.TestCase):
    def test_replay_matched_projects(self):
        certs, projects = set(), set()
        for folder in (DATA, DATA/'confirm'):
            for mtu in (1280, 1420, 1500):
                report = read_report(folder/f'https-{mtu}.json')
                self.assertEqual((report['status'], report['https_mtu']), ('pass', mtu))
                validate(report)
                block, = report['projects']
                projects.add(block['project'])
                certs.add(report['certificate_sha256'])
                rows = block['endpoint_detection']
                self.assertEqual(len(rows), 8)
                for key, row in rows.items():
                    self.assertEqual((row['lab_ipv4'],row['action']), (LEFT, 'observe_only'))
                    self.assertEqual(row['verdict'], 'high_tunnel_evidence' if key=='observation' else 'inconclusive')
                if folder == DATA/'confirm':
                    # A repeated control frame can look like a short response.
                    capture = unpack(block['https']['parallel-mutual'])
                    primary, poll = [_tcp_shape([p for p in capture['packets'] if p['flow_id']==f['flow_id']])
                                     for f in capture['flows']]
                    self.assertGreaterEqual(primary['setup_turns'], 5)
                    self.assertGreaterEqual(poll['short_pairs'], 5)
                    self.assertLess(poll['consecutive_pairs'], 5)
                    self.assertIsNone(_paired({1:primary, 2:poll}))
                    self.assertIsNotNone(_paired({1:primary, 2:dict(poll, consecutive_pairs=poll['short_pairs'])}))
        self.assertEqual((len(projects),len(certs)), (6,6))

    def test_activity_and_endpoint_integrity(self):
        report = read_report(DATA/'activity.json')
        validate(report)
        result = report['projects'][0]['endpoint_detection']['observation']
        self.assertEqual(result['flow_verdicts'], {'inconclusive':3})
        self.assertEqual(result['evidence'][0]['flows'], [1,3])
        for field in ('verdict','lab_ipv4','evidence'):
            changed = deepcopy(report)
            changed['projects'][0]['endpoint_detection']['observation'][field] = None
            with self.assertRaisesRegex(ValueError, 'endpoint assessment'):
                validate(changed)

    def test_parallel_control_integrity(self):
        report = read_report(DATA/'confirm/https-1420.json')
        block = report['projects'][0]
        block['https']['parallel-mutual']['responses'] = ['unverified']
        with self.assertRaisesRegex(ValueError, 'invalid HTTPS control'):
            validate(report)
        del block['https']['parallel-mutual']
        del block['endpoint_detection']['https/parallel-mutual']
        with self.assertRaisesRegex(ValueError, 'missing HTTPS stack'):
            validate(report)
