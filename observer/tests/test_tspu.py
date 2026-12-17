"""Independent packet cases for the conditional policy model."""
import json
from pathlib import Path
import ssl
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import sensor
from test_observer import LOCAL, REMOTE, packet
from test_tls_repetitions import CLIENT, MS, attempt, connect, segment, hello, length
from traffic_detection.hello import ClientHello
from traffic_detection.tspu import CEILING, RateModel, inspect
from traffic_detection.udp import quic_initial


def window(**kwargs):
    return sensor.Window(LOCAL, REMOTE, start=0, adapter='physical', purpose='gateway', **kwargs)


class HelloTest(unittest.TestCase):
    def test_ech_is_only_an_extension_and_not_evidence_of_inner_name(self):
        body = hello(name=None)[9:-2] + length(b'\xfe\x0d' + length(bytes(32)))
        msg = b'\x01' + len(body).to_bytes(3, 'big') + body
        h = ClientHello(7)
        h.feed(7, b'\x16\x03\x03'+length(msg), 0, len(msg)+5)
        self.assertTrue(h.report()['ech_extension'])
        self.assertFalse(h.report()['sni'])
        self.assertIsNone(h.report()['sni_group'])

    def test_fragment_reorder_wrap_and_multi_record(self):
        for split in range(1, len(CLIENT)-5):
            data = CLIENT[:3] + length(CLIENT[5:5+split]) + CLIENT[:3] + length(CLIENT[5+split:])
            for pieces in [(0, 7), (7, 0)]:
                h = ClientHello(0xfffffff9)
                for pos in pieces:
                    chunk = data[7:] if pos else data[:7]
                    h.feed((0xfffffff9+pos) & 0xffffffff, chunk, 0, len(chunk))
                self.assertEqual(h.report()['state'], 'parsed')
                self.assertTrue(h.report()['sni'])
                self.assertFalse(h.report()['ech_extension'])
                self.assertFalse(h.buf or h.seen)

    def test_real_tls13_and_no_secret(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.set_alpn_protocols(['h2', 'http/1.1'])
        out = ssl.MemoryBIO()
        tls = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname='private.example')
        with self.assertRaises(ssl.SSLWantReadError):
            tls.do_handshake()
        data = out.read()
        w = window()
        connect(w)
        for pos in range(0, len(data), 600):
            w.ingest(segment(100, pos=pos, payload=data[pos:pos+600]), (2+pos)*MS)
        snap = w.snapshot(10000*MS)
        report = inspect([snap])
        self.assertEqual(report['counts']['offers_h2'], 1)
        self.assertEqual(report['counts']['offers_tls13'], 1)
        self.assertEqual(report['counts']['sni'], 1)
        for private in ('private.example', LOCAL, REMOTE, data.hex(), b'private.example'.hex()):
            self.assertNotIn(private, json.dumps([snap, report]))

    def test_unavailable_conflict_absence_and_malformed(self):
        h = ClientHello(0)
        h.feed(0, CLIENT[:32], 0, 32)
        self.assertNotIn('sni', h.report())
        h.feed(2, b'x', 0, 1)
        self.assertEqual(h.report(), {'state': 'conflict'})
        for data, state in ((hello(name=None), 'parsed'), (CLIENT[:43]+b'\xff'+CLIENT[44:], 'invalid'),
                            (CLIENT[:7], 'partial'), (b'junk!'+CLIENT, 'other')):
            h = ClientHello(0)
            h.feed(0, data, 0, len(data))
            self.assertEqual(h.report()['state'], state)
            self.assertIs(h.report().get('sni'), False if state == 'parsed' else None)


class PoliciesTest(unittest.TestCase):
    def test_cold_and_warm_and_rolling_cap(self):
        for cold in (True, False):
            w = window(tcp_port=4433)
            if cold:
                connect(w)
            w.ingest(segment(100, payload=CLIENT), 3*MS)
            w.ingest(segment(100, True, payload=bytes(CEILING)), 4*MS)
            w.ingest(segment(100, True, payload=bytes(CEILING)), 5*MS)
            first = w.snapshot(60000*MS)
            self.assertEqual(inspect([first])['counts'].get('past_16k', 0), 0)
            w = w.rotate(60000*MS)
            w.ingest(segment(100, True, payload=bytes(128), pos=CEILING), 61000*MS)
            second = w.snapshot(62000*MS)
            result = inspect([first, second])
            self.assertEqual(result['counts']['past_16k'], 1)
            self.assertEqual(result['counts']['down_overlap'], CEILING)
            self.assertEqual(result['counts']['down_unique'], CEILING+128)
            self.assertEqual(result['counts'].get('above_16k', 0), 128 if cold else 0)
            self.assertEqual(result['counts'].get('hello', 0), int(cold))
            self.assertEqual(result['counts']['connections'], 1)

    def test_lost_and_nonphysical_are_excluded(self):
        w = window()
        attempt(w, 100, MS, 'rst')
        data = w.snapshot(100*MS)
        self.assertEqual(inspect([data])['stages'], {'hello_rst': 1})
        for change in (dict(missed=1), dict(adapter='virtual'), dict(failed=True),
                       dict(filtered=False), dict(purpose='applications')):
            result = inspect([dict(data, **change)])
            self.assertEqual(result['quality'], 'unavailable')
            self.assertEqual(result['stages'], {})

    def test_identity_no_port_leaks_or_other_traffic(self):
        w = window(tcp_port=4433)
        w.ingest(packet(udp=True, payload=b'a'), MS)
        w.ingest(segment(100, flags=2, port=444), MS)
        self.assertEqual(w.packets, 0)
        attempt(w, 100, 2*MS, 'local')
        self.assertEqual(inspect([w.snapshot(100*MS)])['stages'], {'local_close': 1})
        self.assertNotIn('4433', json.dumps(w.snapshot(100*MS)))

    def test_rate_budget_and_refill(self):
        model = RateModel()
        model.add(CEILING, 0)
        self.assertEqual(model.report()['excess'], [0, 0])
        model.add(1800, 100*MS)
        self.assertEqual(model.report(), {'crossed_ms': 100, 'excess': [175, 0]})
        model.add(CEILING, 3000*MS)
        self.assertEqual(model.report()['excess'], [175, 0])

    def test_burst_is_sensitivity_not_identity(self):
        w = window()
        for i in range(4):
            attempt(w, 100+i, 370*i*MS, 'server')
        result = inspect([w.snapshot(2000*MS)])
        self.assertEqual(result['counts']['burst_400'], 1)
        self.assertEqual(result['counts']['burst_350'], 0)
        self.assertTrue(all(p['triggers'] is None for p in result['scenarios'][:2]))
        self.assertEqual(result['stages'], {'server_hello': 4})

    def test_inclusive_burst_boundaries_at_modern_epoch(self):
        for gap in (349999, 350000, 350001, 399999, 400000, 400001, 20000000, 20000001):
            w = window()
            for i in range(4):
                attempt(w, 100+i, i*gap*1000, 'server')
            data = w.snapshot(3*gap*1000+60*MS)
            for origin in (0., 1797500000.2, 1797500000.919113):
                counts = inspect([dict(data, utc=origin)])['counts']
                self.assertEqual(counts['burst_350'], int(gap <= 350000), gap)
                self.assertEqual(counts['burst_400'], int(gap <= 400000), gap)
                self.assertEqual(counts['four_per_minute'], int(3*gap <= 60000000), gap)

    def test_integer_burst_clock_does_not_move_utc_syn_before_start(self):
        w = window()
        connect(w)
        data = w.snapshot(50*MS)
        for utc in (1797500000.0000002,1797500000.0000005,1797500000.0000007):
            report = inspect([dict(data,utc=utc)])
            self.assertEqual(report['tcp'][0]['origin_utc'],utc)

    def test_no_negative_on_incomplete_udp_retains_structural_hit(self):
        prefix = bytes.fromhex('c00000000108') + bytes(8) + b'\x00\x00' + (0x4000+1182).to_bytes(2, 'big')
        data = packet(udp=True, payload=prefix+bytes(1182))
        for length, hit in ((35, False), (46, True), (len(data), True)):
            w = window()
            w.ingest(data[:length], MS, nic=True)
            result = inspect([w.snapshot(2*MS)])
            policies = {r['policy']:r for r in result['scenarios']}
            quic, pair = policies['quic_v1'], policies['vpn_udp']
            self.assertEqual(quic['partial'], length<len(data))
            self.assertEqual(quic['triggers'], int(hit))
            self.assertEqual(quic['evaluation'], 'would_affect_observed_data' if hit else 'insufficient')
            self.assertEqual(pair['evaluation'], 'insufficient' if length<len(data) else 'no_trigger_observed')
        legacy = w.snapshot(2*MS)
        legacy['peers'][0]['flows'][0].pop('udp_observation')
        for p in inspect([legacy])['scenarios']:
            if p['policy'] in ('quic_v1', 'vpn_udp'):
                self.assertTrue(p['partial'])
                self.assertEqual(p['evaluation'], 'insufficient')

    def test_capture_gaps_never_turn_into_negative_policy_evidence(self):
        w = window()
        attempt(w, 100, MS, 'server')
        data = w.snapshot(100*MS)
        again = window()
        attempt(again, 101, MS, 'server')
        lost = dict(again.snapshot(100*MS), missed=1, run='another')
        baseline = inspect([data])
        self.assertIn('no_trigger_observed', {r['evaluation'] for r in baseline['scenarios']})
        for result in (inspect([data], interrupted=True), inspect([data,lost])):
            self.assertEqual(result['quality'],'partial')
            self.assertTrue(all(r['partial'] for r in result['scenarios']))
            self.assertNotIn('no_trigger_observed', {r['evaluation'] for r in result['scenarios']})
            self.assertEqual(result['stages'],baseline['stages'])
        for i in range(1,4):
            attempt(w, 100+i, 300*i*MS, 'server')
        result = inspect([w.snapshot(2000*MS)], interrupted=True)
        burst = next(r for r in result['scenarios'] if r['policy']=='hello_burst')
        self.assertEqual(burst['evaluation'],'would_affect_observed_data')
        self.assertTrue(burst['partial'])

    def test_equal_length_different_names_do_not_trigger_series(self):
        w = window()
        for i in range(4):
            n = 100+i
            connect(w, n, 100*i*MS)
            data = hello(name=f'private-{i}.example'.encode())
            w.ingest(segment(n, payload=data), (100*i+2)*MS)
        report = inspect([w.snapshot(500*MS)])
        self.assertEqual(report['counts']['grouped'], 4)
        self.assertEqual(report['counts']['burst_400'], 0)
        self.assertNotIn('private-', json.dumps(report))

    def test_first_segment_ack_and_parallel_activity_after_cap(self):
        w = window()
        for port in (4433, 4444):
            connect(w, port=port)
        for i in range(128):
            for port in (4433, 4444):
                w.ingest(segment(100, port=port, payload=bytes(100), pos=i*100), (i+2)*MS)
        for port in (4433, 4444):
            # A retransmission must not add another active second.
            w.ingest(segment(100, port=port, payload=bytes(100)), 1005*MS)
        for port in (4433, 4444):
            ack = bytearray(segment(100, True, port=port))
            ack[28:32] = (101 + (100 if port == 4433 else 12800)).to_bytes(4, 'big')
            w.ingest(bytes(ack), 1007*MS)
        result = inspect([w.snapshot(5000*MS)])
        self.assertEqual(result['counts']['after_first'], 2)
        self.assertEqual(result['counts']['ack_beyond_first'], 1)
        self.assertEqual(result['counts']['ack_stuck_first'], 1)
        self.assertEqual(result['activity'], dict(active_bins=1, simultaneous_bins=1,
                          peak_flows=2, largest_share_pct=50, max_gap_s=None))

    def test_quic_initial_structure_and_direction(self):
        for leading, kind in ((b'\xc0\0\0\0\x01', 'v1'), (bytes.fromhex('d06b3343cf'), 'v2')):
            data = leading + b'\x08' + bytes(8) + b'\x00\x00' + (0x4000+1182).to_bytes(2, 'big')
            self.assertEqual(quic_initial(data, 1200), kind)
            for wrong in (data[:-1], data[:5]+bytes(16), data[:5]+b'\xff'+data[6:]):
                self.assertIsNone(quic_initial(wrong, 1200))
            w = window()
            w.ingest(packet(udp=True, payload=data + bytes(1182)), MS)
            w.ingest(packet(incoming=True, udp=True, payload=data + bytes(1182)), 2*MS)
            self.assertEqual(inspect([w.snapshot(3*MS)])['udp'], {'quic_'+kind: 1})

    def test_gateway_udp_rekey_after_sample_limit_and_across_boundary(self):
        token = b'frag'
        request = b'\x01\0\0\0' + token + b'K'*140
        answer = b'\x02\0\0\0' + b'R'*4 + token + b'Z'*80
        for gap, loss, match in ((2, False, True), (35, False, False), (2, True, False)):
            w = window()
            for i in range(120):
                w.ingest(packet(udp=True, payload=b'a'), i*MS)
            w.ingest(packet(udp=True, payload=request), 59_000*MS)
            w.missed = int(loss)
            first = w.snapshot(60_000*MS)
            f = first['peers'][0]['flows'][0]
            self.assertEqual(f['udp_handshakes']['inspected_datagrams'], 96)
            self.assertEqual(f['udp_observation']['inspected_datagrams'], 121)
            w = w.rotate(60_000*MS)
            w.ingest(packet(udp=True, incoming=True, payload=answer), (59+gap)*1000*MS)
            last = w.snapshot(119_000*MS)
            summary = inspect([first, last])
            self.assertEqual(summary['counts'].get('linked_udp_windows', 0), int(match))
            self.assertNotIn(token.decode(), json.dumps([first, last]))

    def test_bad_payload_and_local_timeout_not_a_tls_block(self):
        w = window()
        connect(w)
        w.ingest(segment(100, payload=b'test'), 2*MS)
        self.assertEqual(inspect([w.snapshot(2999*MS)])['stages'], {'unfinished': 1})
        self.assertEqual(inspect([w.snapshot(3010*MS)])['stages'], {'data_waiting': 1})
        w.ingest(segment(100, True, payload=b'reply'), 3050*MS)
        self.assertEqual(inspect([w.snapshot(3100*MS)])['stages'], {'response': 1})
