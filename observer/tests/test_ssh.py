"""Synthetic, anonymous SSH openings. No network or local service required."""
from collections import Counter
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import report
from test_reconnect import capture
from test_tls_repetitions import connect, segment, MS
from test_tspu import window
from traffic_detection.ssh import Identification
from traffic_detection.tspu import inspect
from trial_betty import correlate
from trial_calibration import tunnel_samples
from trial_markdown import markdown
from trial_report import brief, compare, render, summarize

CLIENT = b'SSH-2.0-Go\r\n'
SERVER = b'SSH-2.0-Private_Service private comment\r\n'
KEX = b'\0\0\x02\xec\x0a\x14'  # 752 bytes incl. length. Only the header is captured.


def sample(**kw):
    return capture(CLIENT+KEX, SERVER+KEX, **kw)


class IdentificationTests(unittest.TestCase):
    def test_fragment_reordering_wrap_and_no_raw_data(self):
        data = b'hello\r\nnotice\n' + SERVER + KEX
        for split in range(1, len(data)):
            for reverse in (True, False):
                parser = Identification(0xfffffffc, server=True)
                pieces = [(0, data[:split]), (split, data[split:])]
                for i, (pos, part) in enumerate(reversed(pieces) if reverse else pieces):
                    parser.feed((0xfffffffc+pos) & 0xffffffff, b'xx'+part, 2, len(part), (1+i)*MS)
                result = parser.report()
                self.assertEqual(result['state'], 'kexinit')
                self.assertEqual(result['identification_bytes'], len(SERVER))
                self.assertEqual(result['kexinit_ms'], 2)
                self.assertFalse(parser.buf or parser.seen)
                self.assertNotIn('Private', json.dumps(result))

    def test_bounds_and_format(self):
        def parse(line, server=False):
            p = Identification(1, server=server)
            p.feed(1, line, 0, len(line), MS)
            return p.report()
        for bad in (b'GET / HTTP/1.1\r\n'+CLIENT, b'prefix'+CLIENT, b'SSH-2.0-\r\n',
                    b'SSH-2.0-Null\0Byte\r\n', b'SSH-2.0-name\n', b'SSH-1.5-foo\r\n',
                    b'SSH-2.0-'+b'a'*246+b'\r\n', b'SSH-1.99-foo\n'):
            self.assertNotIn('version', parse(bad+KEX))
        self.assertEqual(parse(b'SSH-2.0-'+b'a'*245+b'\r\n'+KEX)['state'], 'kexinit')
        self.assertEqual(parse(b'SSH-1.99-compat\n'+KEX, True)['version'], '1.99')
        for prefix in (b'x'*1024+b'\n', b'SSH-bad\r\n', b'\0\xff\n'):
            self.assertNotIn('version', parse(prefix+SERVER+KEX, True))
        for bad in (KEX[:-1], KEX[:-1]+b'\x15', KEX[:4]+b'\x03\x14',
                    b'\0\0\0\x14\x04\x14', b'\0\0\x02\xed\x07\x14', b'\xff'*4+b'\x07\x14'):
            self.assertNotEqual(parse(CLIENT+bad)['state'], 'kexinit')

    def test_conflict_gap_and_retransmit(self):
        p = Identification(100)
        p.feed(100, CLIENT, 0, len(CLIENT), MS)
        p.feed(100, CLIENT, 0, len(CLIENT), 2*MS)
        p.feed(101+len(CLIENT), KEX, 0, len(KEX), 3*MS)
        self.assertEqual(p.report()['identification_ms'], 1)
        self.assertNotIn('kexinit_ms', p.report())
        p.feed(100, b'X', 0, 1, 4*MS)
        self.assertEqual(p.report(), {'state':'conflict'})


class SshTrialTests(unittest.TestCase):
    def test_observed_without_service_and_tls_separation(self):
        run = sample()
        r = summarize(run)
        o = r['opening']
        self.assertEqual((o['coverage'], o['observed'], o['tls_observed'], o['ssh_observed']),
                         ('observed', 1, 0, 1))
        self.assertEqual((o['sni_na'], o['sni_absent'], o['sni_unknown']), (1, 0, 0))
        self.assertIsNone(o['reference'])
        row, = o['connections']
        self.assertEqual((row['protocol'], row['ssh_ms'], row['complete']), ('ssh', 12, False))
        self.assertIsNone(row['selected_tls'])
        self.assertIsNone(row['sni'])
        self.assertEqual(r['dpi']['stages'], {'ssh_kexinit': 1})
        self.assertEqual(brief(r)['opening']['hello_pairs'], 0)
        self.assertEqual(brief(r)['opening']['selected_tls'], {})
        tcp = run['windows'][0]['peers'][0]['flows'][0]['tcp_progress']
        output = json.dumps([r, run]) + render(r) + markdown([r]) + str(report.flow_lines(1, tcp))
        self.assertNotIn('Private_Service', output)
        self.assertNotIn('private comment', output)
        for text in (render(r), markdown([r]), str(report.flow_lines(1, tcp))):
            self.assertIn('KEXINIT', text)

    def test_partial_late_missing_and_midstream_never_confirm(self):
        for run in (sample(t=90), sample(ready=21), sample(missed=1), capture(CLIENT+KEX, b'other'),
                    capture(CLIENT, SERVER), capture(CLIENT+KEX, SERVER+KEX[:-1])):
            self.assertNotEqual(summarize(run)['opening']['coverage'], 'observed')
        r = summarize(capture(CLIENT, SERVER))
        self.assertEqual(r['dpi']['stages'], {'ssh_identification':1})
        self.assertFalse(r['opening']['connections'][0]['ssh_complete'])
        w = window()
        w.ingest(segment(100, payload=CLIENT+KEX), MS)
        w.ingest(segment(100, True, payload=SERVER+KEX), 2*MS)
        self.assertEqual(inspect([w.snapshot(4*MS)])['stages'], {'midstream':1})

    def test_server_first_and_window_rotation(self):
        w = window()
        connect(w)
        w.ingest(segment(100, True, payload=SERVER+KEX), 2*MS)
        w.ingest(segment(100, payload=CLIENT), 3*MS)
        first = w.snapshot(4*MS)
        w = w.rotate(4*MS)
        w.ingest(segment(100, pos=len(CLIENT), payload=KEX), 5*MS)
        result = inspect([first, w.snapshot(10*MS)])
        self.assertEqual(result['counts']['ssh_kexinit'], 1)
        self.assertEqual(result['tcp'][0]['ssh']['client']['kexinit_ms'], 5)
        self.assertEqual(inspect([first])['stages'], {'ssh_identification':1})

    def test_role_matching_calibration_and_legacy(self):
        run = sample()
        run['windows'][0]['boundary'] = 'opening'
        start = run['reconnect']['connect_utc']
        run['reconnect']['verified_ms'] = 85
        connections = summarize(run)['opening']['connections']
        for reason in ('session', 'recovery', 'redial'):
            e = dict(role='ssh', reason=reason, port=42312, startMs=round(start*1000)+10,
                     tcpUs=1234, attempt=1)
            def match(events, links):
                return correlate(dict(events=events, omitted=0), links, connections, start)
            self.assertIsNone(match([e], {1:2})['events'][0]['connection'])
            self.assertIsNone(match([e,e], {1:42312})['events'][0]['connection'])
            self.assertIsNone(match([dict(e, startMs=e['startMs']+300)], {1:42312})['events'][0]['connection'])
            with self.assertRaises(ValueError):
                match([dict(e,reason='udp_demand')], {1:42312})
            run['reconnect']['diagnostics'] = match([e], {1:42312})
            r = summarize(run)
            self.assertEqual(brief(r)['opening']['matched_roles'], {'ssh':1})
            self.assertNotIn('42312', str(r['opening']['diagnostics']))
            self.assertIn('| 1 | SSH |', markdown([r]))
        prefixes = []
        self.assertEqual(tunnel_samples(run, Counter(), prefixes=prefixes)[0], [])
        self.assertEqual(prefixes, [])
        del run['windows'][0]['peers'][0]['flows'][0]['tcp_progress']['ssh']
        legacy = summarize(run)
        self.assertEqual(legacy['opening']['coverage'], 'partial')
        self.assertEqual(legacy['dpi']['stages'], {'response':1})

    def test_kexinit_timing_uses_last_required_byte(self):
        run = sample(ready=25)
        w = window()
        connect(w)
        w.ingest(segment(100, payload=CLIENT+KEX[:-1]), 2*MS)
        w.ingest(segment(100, True, payload=SERVER+KEX), 7*MS)
        w.ingest(segment(100, pos=len(CLIENT)+5, payload=KEX[-1:]), 26*MS)
        run['windows'] = [w.snapshot(5000*MS)]
        run['reconnect']['connect_utc'] = w.utc
        o = summarize(run)['opening']
        self.assertEqual(o['connections'][0]['ssh_ms'], 26)
        self.assertEqual(o['coverage'], 'partial')
        run['reconnect']['ready_ms'] = 26
        self.assertEqual(summarize(run)['opening']['coverage'], 'observed')

    def test_compare_tls_ssh_and_previous_ssh(self):
        current = summarize(sample())
        other = summarize(dict(capture(), id='previous'))
        result = compare(current, other)
        self.assertNotIn('hello_delay_delta_ms', result)
        self.assertNotIn('ssh_kexinit_delta_ms', result)
        self.assertIn('opening_protocol', result['different_context'])
        other = summarize(dict(sample(t=9), id='previous'))
        self.assertEqual(compare(current, other)['ssh_kexinit_delta_ms'], 1)
