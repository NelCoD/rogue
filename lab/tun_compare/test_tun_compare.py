"""Offline regression checks. No Docker daemon or tunnel permissions required."""
from copy import deepcopy
from pathlib import Path
import unittest

from report_store import read_report
from audit import direction, summarize
from run import IFACES, NS, PROFILES, metrics, plan, validate


class TunComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[2] / 'research/tun-compare-20261206/series.json'
        cls.report = read_report(path)

    def test_plan_rotates_transport_order_and_is_complete(self):
        for seed in (1, 17, 20261206):
            schedule = plan(seed)
            self.assertEqual(len(schedule), 9)
            for t in IFACES:
                self.assertCountEqual([p for name, (p,) in schedule if name == t], PROFILES)
            for index in range(3):
                self.assertCountEqual([name for name, _ in schedule[index::3]], IFACES)
            self.assertEqual(len(plan(seed, 'rogue')), 3)

    def test_archived_run(self):
        rows = summarize(self.report)
        self.assertEqual(len(rows), 9)
        self.assertEqual(sum(r['udp_sent'] for r in rows), 5400)
        self.assertTrue(all(r['window_seconds'] == 10 for r in rows))

    def test_incomplete_or_forged_plan(self):
        for mode in ('status', 'missing', 'duplicate', 'seed', 'overlap'):
            rep = deepcopy(self.report)
            first, second = rep['projects'][:2]
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                if mode == 'status':
                    rep['status'] = 'incomplete'
                if mode == 'missing':
                    rep['projects'].pop()
                    rep['plan'].pop()
                if mode == 'duplicate':
                    second['project'] = first['project']
                if mode == 'seed':
                    first['sessions'][0]['seed'] += 1
                if mode == 'overlap':
                    second['sessions'][0]['utc'] = first['sessions'][0]['utc']
                summarize(rep)

    def test_isolation_and_link_evidence(self):
        for key in ('bypass', 'route', 'mtu', 'offload', 'gso', 'oversize', 'direction', 'cleanup'):
            rep = deepcopy(self.report)
            b = rep['projects'][0]
            row = b['sessions'][0]
            if key == 'bypass':
                b['blocked_after_stop'] = False
            if key == 'route':
                b['route']['route'] = '10.246.3.3 dev eth0 src 10.253.240.2'
            if key == 'mtu':
                b['route']['mtu'] = 1500
            if key == 'offload':
                b['network']['server']['udp_segmentation']['after'] = True
            if key == 'gso':
                b['network']['router'][0]['after']['gso'] = True
            if key == 'oversize':
                row['end']['oversize'] = 1
            if key == 'direction':
                row['start']['up']['options']['delay'] = {'delay': .123}
            if key == 'cleanup':
                b['cleanup'] = False
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(rep)

    def test_counter_and_measurement_integrity(self):
        for key in ('empty', 'source', 'idle', 'reset', 'cpu', 'schedule', 'metric', 'seed'):
            rep = deepcopy(self.report)
            row = next(b['sessions'][0] for b in rep['projects'] if b['sessions'][0]['profile'] == 'loss')
            if key == 'empty':
                row['app']['tcp_bytes_by_second'] = [0] * rep['seconds']
            if key == 'source':
                row['app']['nat_source'] = '10.246.1.2'
            if key == 'idle':
                row['outer_ns'] = [1] * 7
            if key == 'reset':
                row['end']['down']['packets'] = 0
            if key == 'cpu':
                row['cpu_end']['entry'] = 0
            if key == 'schedule':
                row['app']['udp_send_offset_ns'].pop()
            if key == 'metric':
                row['metrics']['tcp_mbps'] += 1
            if key == 'seed':
                row['end']['up']['options']['seed'] -= 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(rep)

    def test_late_replies_count_against_percentile(self):
        rep = deepcopy(self.report)
        row = rep['projects'][0]['sessions'][0]
        rtts = row['app']['udp_rtt_ns']
        rtts[:] = [NS // 25] * 569 + [None] * 30 + [NS + 1]
        row['metrics'] = metrics(row, 60)
        result = summarize(rep)[0]
        self.assertEqual(result['udp_missed_1s'], 31)
        self.assertEqual(result['udp_late_replies'], 1)
        self.assertEqual(result['udp_unobserved'], 30)
        self.assertEqual(sum(result['udp_on_time_by_window']), 569)
        self.assertEqual(result['udp_p95_on_time_ms'], 40)
        self.assertIsNone(result['udp_p95_with_deadline_ms'])
        rtts[-1] = NS
        row['metrics'] = metrics(row, 60)
        self.assertEqual(summarize(rep)[0]['udp_p95_with_deadline_ms'], 1000)

    def test_aggregated_udp_drop_bias(self):
        start = {'options': {}, 'packets': 0, 'drops': 0, 'qlen': 0}
        row = {'profile': 'loss', 'start': {'down': start},
               'end': {'down': dict(start, packets=99750, drops=250)}}
        with self.assertRaises(ValueError):
            direction(row, 'down')
        row['end']['down'] = dict(start, packets=98990, drops=1000, qlen=10)
        self.assertEqual(direction(row, 'down')['pct'], 1.0)
        row['end']['down']['options'] = {'delay': {'jitter': .005}}
        with self.assertRaises(ValueError):
            direction(row, 'down')


if __name__ == '__main__':
    unittest.main()
