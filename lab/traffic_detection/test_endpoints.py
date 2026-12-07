from copy import deepcopy
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from traffic_detection.endpoints import assess, lab_address, tun_block, unpack
from traffic_detection.run import endpoint_report
from tun_compare.report_store import read_report

ROOT = LAB.parent / 'research'
OLD = ROOT / 'tun-flow-20261206' / 'https-1500-20261206.json'
MATRIX = ROOT / 'tspu-20261206' / 'block-1.packets.json.gz'
HIGH = 'high_tunnel_evidence'


def subset(cap, ids):
    return dict(cap, **{k: [row for row in cap[k] if row['flow_id'] in ids] for k in ('flows', 'packets')})


class EndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.block = next(b for b in read_report(OLD)['projects'] if b['transport'] == 'rogue_split')
        cls.raw = unpack(cls.block['observation'])
        cls.xray = json.loads(gzip.decompress(MATRIX.read_bytes()))['vless_tls']

    def test_two_inconclusive_flows_and_same_stack_web_controls(self):
        result = tun_block(self.block)
        self.assertEqual(result['observation']['flow_verdicts'], {'inconclusive': 2})
        self.assertEqual(result['observation']['verdict'], 'review')
        self.assertEqual(result['observation']['reason'], 'also_seen_in_direct_http2')
        self.assertEqual(result['observation']['tcp_lengths'], 'legacy_ip_estimate')
        self.assertEqual(tun_block(self.block,rules='v1')['observation']['verdict'], HIGH)
        self.assertEqual(result['observation']['action'], 'observe_only')
        self.assertEqual(result['observation']['evidence'][0]['flows'], [1, 2])
        self.assertEqual(len(result), 7)
        for name, row in result.items():
            if name.startswith('https/'):
                self.assertNotEqual(row['verdict'], HIGH)
        for fid in (1, 2):
            self.assertNotEqual(assess(subset(self.raw, [fid]))['verdict'], HIGH)

    def test_only_measurements_affect_decision_and_no_mutation(self):
        raw = deepcopy(self.raw)
        original = deepcopy(raw)
        expected = assess(raw)
        self.assertEqual(raw, original)
        self.assertEqual(assess(dict(raw, run_id='web', group='https', port=443, vpn_detection={},
                                     endpoint_detection={'verdict':'review'}, sni='invalid')), expected)
        self.assertIsNone(expected['lab_ipv4'])
        self.assertEqual(assess(raw, '192.168.1.10'), dict(expected, lab_ipv4='192.168.1.10'))
        for ip in ('203.0.113.1', '::1', '127.0.0.1', '8.8.8.8', '172.32.0.1'):
            with self.assertRaises(ValueError):
                lab_address(ip)

    def test_bad_quality_or_slice_cannot_vote(self):
        for change in [dict(quality='incomplete'), dict(kernel={'drops':1}), dict(kernel={}),
                       dict(stop_reason='time_limit'), dict(phase_check='valid'), dict(drain_complete=False),
                       dict(unparseable={'short_vlan':1}), dict(excluded_by_limits=1),
                       dict(checkpoints=[{'drain_complete':False}])]:
            with self.subTest(change=change):
                self.assertEqual(assess(dict(self.raw, **change))['verdict'], 'inconclusive')
        raw = deepcopy(self.raw)
        raw['packets'][-1]['capture_elapsed_ns'] = -1
        with self.assertRaises(ValueError):
            assess(raw)

    def test_no_pair_after_delayed_restart_or_changed_opening(self):
        for mode in ('late', 'different', 'restart'):
            raw = deepcopy(self.raw)
            packets = [p for p in raw['packets'] if p['flow_id'] == 2]
            if mode == 'late':
                raw['capture_duration_ns'] += 10**9
                for p in packets:
                    p['capture_elapsed_ns'] += 10**9
            elif mode == 'different':
                next(p for p in packets if p['ip_bytes'] > 1000)['ip_bytes'] -= 30
            else:
                packets[-1]['tcp_flags']['syn'] = True
            with self.subTest(mode=mode):
                for rules in ('v1','v2'):
                    self.assertEqual(assess(raw,rules=rules)['evidence'], [])

    def test_tcp_lengths_require_full_and_valid_coverage(self):
        cap = deepcopy(self.raw)
        cap['packets'][0]['tcp_payload_bytes'] = 0
        self.assertEqual(assess(cap)['reason'], 'partial_tcp_lengths')
        for p in cap['packets']:
            p['tcp_payload_bytes'] = p['ip_bytes'] - (60 if p['tcp_flags']['syn'] else 52)
        for invalid in (-1, True, 1.5, 100, 7):
            cap['packets'][0]['tcp_payload_bytes'] = invalid
            with self.assertRaisesRegex(ValueError, 'TCP payload length'):
                assess(cap)

    def test_ack_with_options_does_not_end_the_first_flight(self):
        from traffic_detection.endpoints import _tcp_shape
        from traffic_detection.prefixes import starts
        cap = deepcopy(subset(self.raw,[1]))
        for p in cap['packets']:
            p['tcp_payload_bytes'] = max(0, p['ip_bytes'] - 52) if not p['tcp_flags']['syn'] else 0
        first = next(i for i,p in enumerate(cap['packets']) if p['tcp_payload_bytes'])
        prefix=starts(cap,exact=True)
        shape=_tcp_shape(cap['packets'],exact=True)
        ack=dict(cap['packets'][first],direction='server_to_client',ip_bytes=64,tcp_payload_bytes=0)
        cap['packets'].insert(first+1,ack)
        self.assertNotEqual(starts(cap),prefix)
        self.assertEqual(starts(cap,exact=True),prefix)
        self.assertEqual(_tcp_shape(cap['packets'],exact=True),shape)

    def test_repeated_cold_profile_requires_distinct_starts(self):
        cap = deepcopy(subset(self.xray, [1, 2, 3]))
        self.assertEqual(assess(cap)['verdict'], HIGH)
        self.assertEqual(assess(subset(cap, [1, 2]))['verdict'], 'review')
        for p in cap['packets']:
            p['capture_elapsed_ns'] = p['elapsed_ns']
        self.assertEqual(assess(cap)['verdict'], 'review')

    def test_linked_udp_requires_coverage_and_bidirectional_traffic(self):
        wire = dict(status='observed', inspected_datagrams=8, signals={'wireguard':'linked_exchange'})
        flow = dict(flow_id=1, transport='udp', udp_handshakes=wire)
        packets = [dict(flow_id=1, transport='udp', capture_elapsed_ns=i, ip_bytes=148,
                        direction='server_to_client' if i%2 else 'client_to_server') for i in range(8)]
        cap = dict(self.raw, flows=[flow], packets=packets)
        self.assertEqual(assess(cap)['verdict'], HIGH)
        for change in [dict(status='unavailable'), dict(inspected_datagrams=7),
                       dict(signals={'openvpn':'single_message'}), dict(signals={'bogus':'linked_exchange'})]:
            flow['udp_handshakes'] = dict(wire, **change)
            self.assertNotEqual(assess(cap)['verdict'], HIGH)
        flow['udp_handshakes'] = wire
        packets[-1]['direction'] = 'client_to_server'
        self.assertNotEqual(assess(cap)['verdict'], HIGH)

    def test_mixed_service_downgrades_the_address(self):
        web = json.loads(gzip.decompress((ROOT/'tspu-20261206/tun/project-1.packets.json.gz').read_bytes()))['https']
        cap = deepcopy(self.xray)
        cap['capture_duration_ns'] = max(cap['capture_duration_ns'], web['capture_duration_ns'])
        for key in ('packets','flows'):
            cap[key].extend(dict(row,flow_id=99) for row in web[key] if row['flow_id']==1)
        self.assertEqual(assess(cap)['reason'], 'mixed_web_evidence')
        self.assertEqual(assess(cap)['verdict'], 'review')

    def test_archives_and_duplicate_or_ambiguous_scope(self):
        result = endpoint_report([OLD])
        self.assertEqual(result['observations'], 14)
        self.assertEqual(result['counts'].get(HIGH,0), 0)
        self.assertEqual(endpoint_report([OLD],rules='v1')['counts'][HIGH], 1)
        for paths, address in [([OLD, OLD], None), ([OLD], '10.1.2.3'), ([MATRIX], '10.1.2.3')]:
            with self.assertRaises(ValueError):
                endpoint_report(paths, address)
        broken = deepcopy(self.block)
        broken['observation']['sha256'] = '0'*64
        with self.assertRaises(ValueError):
            tun_block(broken)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/'one.json'
            path.write_text(json.dumps(dict(full=self.raw, slice=dict(self.raw, phase_check='valid'))))
            row, = endpoint_report([path], '10.1.2.3')['results']
            self.assertEqual(row['lab_ipv4'], '10.1.2.3')
            with self.assertRaises(ValueError):
                endpoint_report([path, path])


if __name__ == '__main__':
    unittest.main()
