"""Passive diagnostics with synthetic packets and a local SSL memory BIO."""
import json
from pathlib import Path
import ssl
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import report
from history import History, analyze
from repetitions import for_window
from sensor import Window
from tcp_progress import summarize
from test_observer import LOCAL, REMOTE, OTHER, packet
from ui import details

MS = 1_000_000
MINUTE = 60_000 * MS
MASK = 0xffffffff


def length(value):
    return len(value).to_bytes(2, 'big') + value


def hello(server=False, name=b'private.example', *, tls13=False):
    base = b'\x03\x03' + bytes(32) + b'\x00'
    if server:
        body = base + b'\x13\x01\x00\x00\x00'
    else:
        ext = b'\x00\x00' + length(length(b'\x00' + length(name))) if name else b''
        if tls13:
            ext += b'\x00\x2b' + length(b'\x04\x03\x04\x03\x03')
        body = base + b'\x00\x02\x13\x01\x01\x00' + length(ext)
    msg = bytes([2 if server else 1]) + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x03' + length(msg)


CLIENT, SERVER = hello(), hello(True)
ALERT = b'\x15\x03\x03\x00\x02\x02\x28'


def segment(n, incoming=False, *, flags=16, payload=b'', pos=0, remote=REMOTE, port=4433):
    seq = ((7000 if incoming else n) + (0 if flags & 2 else 1) + pos) & MASK
    ack = (n + 1 if incoming else 7001) & MASK
    frame = bytearray(packet(remote, incoming, flags=flags, payload=payload, seq=seq, ack=ack))
    at = 20 if incoming else 22
    frame[at:at+2] = port.to_bytes(2, 'big')
    return bytes(frame)


def connect(w, n=100, at=0, **kw):
    w.ingest(segment(n, flags=2, **kw), at)
    w.ingest(segment(n, True, flags=18, **kw), at + MS)


def attempt(w, n, at, event='fin', **kw):
    connect(w, n, at, **kw)
    w.ingest(segment(n, payload=CLIENT, **kw), at + 2*MS)
    if event == 'wait':
        return
    flags = {'fin': 17, 'rst': 20, 'local': 17}.get(event, 16)
    payload = {'alert': ALERT, 'server': SERVER}.get(event, b'')
    w.ingest(segment(n, event != 'local', flags=flags, payload=payload, **kw), at + 10*MS)


def tls(w, at=100*MS):
    return summarize(w.snapshot(at))[1][1]['tls']


class TlsTest(unittest.TestCase):
    def test_origins_replies_privacy_and_timing(self):
        w = Window(LOCAL, start=0)
        attempt(w, 100, MS, 'server')
        self.assertEqual(tls(w), dict(client='client', server='server', server_name_extension=True,
                                     client_ms=2, reply_ms=10, delay_ms=8))
        d = w.snapshot(200*MS)
        text = details(d, analyze(d), [])
        self.assertIn('ServerHello ↓ 10.0 мс', text)
        self.assertIn('медиана до ServerHello  8.00 мс', text)
        self.assertIn('расширение SNI  видно', text)
        for hidden in ('private.example', '4433', REMOTE, LOCAL, CLIENT.hex()):
            self.assertNotIn(hidden, json.dumps(d['peers']) + json.dumps(d['repetitions']) + text.split('Ход TCP')[-1])
        for prefix in next(iter(w.by_tuple.values())).tcp.opening.ends:
            self.assertEqual(len(prefix.buf), 0)

    def test_client_hello_generated_by_local_ssl_library(self):
        output = ssl.MemoryBIO()
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(ssl.MemoryBIO(), output,
                                                                  server_hostname='private.example')
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        payload = output.read()
        w = Window(LOCAL, start=0)
        connect(w)
        w.ingest(segment(100, payload=payload)[:242], 2*MS, nic=True)
        self.assertEqual(tls(w)['client'], 'client')
        self.assertIn(tls(w)['server_name_extension'], (True, None))
        self.assertNotIn('private.example', json.dumps(w.snapshot(100*MS)))

    def test_segment_boundaries_duplicates_and_sequence_wrap(self):
        for split in range(1, 11):
            for reverse in (False, True):
                w = Window(LOCAL, start=0)
                n = MASK - 3
                connect(w, n)
                parts = [(0, CLIENT[:split]), (split, CLIENT[split:])]
                if reverse:
                    parts.reverse()
                for pos, part in parts:
                    w.ingest(segment(n, pos=pos, payload=part), 2*MS)
                    w.ingest(segment(n, pos=pos, payload=part), 3*MS)
                self.assertEqual(tls(w)['client'], 'client')
                self.assertIsNone(tls(w)['server_name_extension'])

    def test_sni_visibility_truncation_and_invalid_lengths(self):
        for payload, cap, expected in ((hello(name=None), 200, False), (CLIENT, 45, None),
                                       (CLIENT, 56, True), (CLIENT[:43]+b'\xff'+CLIENT[44:], 200, None)):
            w = Window(LOCAL, start=0)
            connect(w)
            w.ingest(segment(100, payload=payload)[:40+cap], 5*MS, nic=True)
            self.assertIs(tls(w)['server_name_extension'], expected)
        for i in range(1, 11):
            w = Window(LOCAL, start=0)
            connect(w)
            w.ingest(segment(100, payload=CLIENT)[:40+i], 3*MS, nic=True)
            self.assertEqual(tls(w)['client'], 'partial')

    def test_no_search_in_application_data_or_without_paired_syn(self):
        w = Window(LOCAL, start=0)
        w.ingest(segment(100, payload=CLIENT), MS)
        self.assertIsNone(tls(w))
        for value in (b'GET / HTTP/1.1'+CLIENT, SERVER, CLIENT[:3]+b'\x40\x01'+CLIENT[5:],
                      CLIENT[:6]+bytes(3)+CLIENT[9:], CLIENT[:3]+b'\x00\x01'+CLIENT[5:]):
            w = Window(LOCAL, start=0)
            connect(w)
            w.ingest(segment(100, payload=value), 3*MS)
            w.ingest(segment(100, pos=len(value), payload=CLIENT), 5*MS)
            self.assertNotEqual(tls(w)['client'], 'client')

    def test_missing_and_conflicting_prefixes(self):
        w = Window(LOCAL, start=0)
        connect(w)
        w.ingest(segment(100, pos=100, payload=CLIENT), 3*MS)
        self.assertEqual(tls(w)['client'], 'partial')
        w.ingest(segment(100, payload=CLIENT[:7]), 4*MS)
        w.ingest(segment(100, payload=b'X'+CLIENT[1:]), 5*MS)
        self.assertEqual(tls(w)['client'], 'conflict')

    def test_late_server_across_window_and_sample_cap(self):
        w = Window(LOCAL, start=0)
        attempt(w, 100, MINUTE - 20*MS, 'wait')
        for n in range(110):
            w.ingest(segment(100, True), MINUTE - 2*MS + n)
        before = w.snapshot(MINUTE)
        w = w.rotate(MINUTE)
        w.ingest(segment(100, True, payload=SERVER), MINUTE + 2*MS)
        self.assertEqual(tls(w, MINUTE+5*MS)['delay_ms'], 20)
        self.assertEqual(summarize(before)[1][1]['tls']['server'], 'empty')


class RepeatTest(unittest.TestCase):
    def test_three_distinct_attempts_and_legacy_replay(self):
        w = Window(LOCAL, start=0)
        for i in range(4):
            attempt(w, 101+i, i*20*MS, 'fin' if i < 3 else 'wait')
        d = w.snapshot(90*MS)
        row, = d['repetitions']
        self.assertEqual(row, dict(node=1, event='data_fin', count=3, attempts=4, hellos=3,
                                   windows=1, flows=[1, 2, 3]))
        self.assertIn('×3', report.brief(summarize(d)[1], row))
        text = details(d, analyze(d), [], repeats_only=True)
        self.assertIn('3 из 4 попыток', text)
        self.assertNotIn('    #4 ', text)
        orig = analyze(d)
        del d['repetitions']
        d['sensor_version'] = 2
        for f in d['peers'][0]['flows']:
            del f['tcp_progress']['tls'], f['tcp_progress']['age_ms']
        text = details(d, analyze(d), [])
        self.assertIn('порт неизвестен', text)
        self.assertIn('не измерялось', text)
        self.assertNotIn('ClientHello', text)
        self.assertEqual(analyze(d), orig)
        self.assertEqual(for_window(d, summarize(d))[0]['hellos'], 0)

    def test_three_windows_and_expiry(self):
        w = Window(LOCAL, start=0)
        for i, event in enumerate(('rst', 'rst', 'rst', 'server')):
            attempt(w, 101+i, i*MINUTE, event)
            at = (i+1)*MINUTE
            d = w.snapshot(at)
            if i == 2:
                p, = d['repetitions']
                self.assertEqual((p['count'], p['windows'], p['flows']), (3, 3, [1]))
                self.assertEqual(d['repetitions'], w.snapshot(at)['repetitions'])
            else:
                self.assertFalse(d['repetitions'])
            w = w.rotate(at)
            self.assertLessEqual(len(w.cohorts), 2)

    def test_ports_nodes_and_outcomes_stay_separate(self):
        w = Window(LOCAL, start=0)
        attempt(w, 1, 0)
        attempt(w, 2, 20*MS)
        attempt(w, 3, 40*MS, port=8443)
        attempt(w, 4, 60*MS, remote=OTHER)
        attempt(w, 5, 80*MS, 'local')
        attempt(w, 6, 100*MS, 'rst')
        self.assertFalse(w.snapshot(130*MS)['repetitions'])

    def test_late_ack_does_not_repeat_a_reported_series(self):
        w = Window(LOCAL, start=0)
        for i in range(3):
            attempt(w, i+10, i*20*MS)
        self.assertEqual(len(w.snapshot(MINUTE)['repetitions']), 1)
        w = w.rotate(MINUTE)
        w.ingest(segment(12, pos=len(CLIENT)), MINUTE+MS)
        self.assertFalse(w.snapshot(MINUTE+2*MS)['repetitions'])
        attempt(w, 13, MINUTE+3*MS)
        p, = w.snapshot(MINUTE+20*MS)['repetitions']
        self.assertEqual((p['count'], p['attempts']), (4, 4))

    def test_only_the_first_end_counts(self):
        w = Window(LOCAL, start=0)
        for i in range(3):
            attempt(w, i+10, i*20*MS, 'local')
            w.ingest(segment(i+10, True, flags=20), (i*20 + 15)*MS)
        self.assertFalse(w.snapshot(80*MS)['repetitions'])
        self.assertFalse(w.snapshot(80*MS, failed=True)['attempts_checked'])

    def test_missing_capture_excludes_and_breaks_series(self):
        for global_loss in (False, True):
            w = Window(LOCAL, start=0)
            for i in range(3):
                attempt(w, i, 20*i*MS)
            if global_loss:
                w.missed = 1
            else:
                w.ingest(packet()[:-1], 70*MS)
            self.assertFalse(w.snapshot(MINUTE)['repetitions'])
            w = w.rotate(MINUTE)
            attempt(w, 4, MINUTE)
            self.assertFalse(w.snapshot(2*MINUTE)['repetitions'])

    def test_retries_and_same_flow_across_minutes(self):
        w = Window(LOCAL, start=0)
        for i in range(3):
            for n in range(5):
                w.ingest(segment(100, flags=2), i*MINUTE + n*MS)
            self.assertFalse(w.snapshot((i+1)*MINUTE)['repetitions'])
            w = w.rotate((i+1)*MINUTE)

    def test_pending_clears_after_progress_without_mutating_previous_preview(self):
        for paired in (True, False):
            w = Window(LOCAL, start=0)
            for i in range(3):
                if paired:
                    attempt(w, 1+i, i*20*MS, 'wait')
                else:
                    w.ingest(segment(1+i, flags=2), i*20*MS)
            self.assertFalse(w.snapshot(2000*MS)['repetitions'])
            preview = w.snapshot(4000*MS)
            w.ingest(segment(3, True, flags=16 if paired else 18, payload=SERVER if paired else b''), 5000*MS)
            self.assertFalse(w.snapshot(6000*MS)['repetitions'])
            self.assertEqual(preview['repetitions'][0]['event'], 'data_wait' if paired else 'syn_wait')

    def test_incoming_alert_and_early_reset(self):
        for kind in ('alert', 'syn_rst'):
            w = Window(LOCAL, start=0)
            for n in range(3):
                at = n*20*MS
                if kind == 'alert':
                    attempt(w, n, at, 'alert')
                else:
                    w.ingest(segment(n, flags=2), at)
                    w.ingest(segment(n, True, flags=20), at+MS)
            d = w.snapshot(100*MS)
            self.assertEqual(d['repetitions'][0]['event'], kind)
            if kind == 'alert':
                self.assertIn('TLS Alert ↓', details(d, analyze(d), []))

    def test_history_counts_and_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = History(Path(tmp)/'copy.db')
            try:
                w = Window(LOCAL, start=0)
                for i in range(3):
                    attempt(w, i+10, i*20*MS)
                    d = w.snapshot((i+1)*20*MS)
                    key = db.add(d, 'test', analyze(d))
                    self.assertEqual(db.replay(key), d)
                group, = db.compare(1)
                self.assertEqual((group['repeated'], group['inspected']), (1, 3))
                db.clear()
                self.assertEqual(db.db.execute('SELECT count(*) FROM tcp_series').fetchone()[0], 0)
            finally:
                db.close()
