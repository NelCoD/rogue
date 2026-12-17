"""Reproduce the control results, counterfactuals and local joins without real traffic."""
from contextlib import closing, redirect_stderr, contextmanager
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import trial
import trial_betty as betty
import trial_browser as browser
import sensor
from test_observer import LOCAL, REMOTE
from test_tls_repetitions import segment
from test_reconnect import capture, GATEWAY
from traffic_detection.classify import behavioral_evidence, profile
from trial_audit import held_out, initial_windows
from trial_markdown import publish
from trial_report import compare, summarize
from trial_shapes import calibration, evaluate
from trial_store import Trials, RETENTION


def sample():
    run = capture()
    win = run['windows'][0]
    win['boundary'] = 'opening'
    packets = win['peers'][0]['packets']
    for i in range(32):
        packets.append(dict(packets[2+i%2], capture_elapsed_ns=(30+i)*1_000_000))
    return run


class ReferenceTests(unittest.TestCase):
    def test_distance_explanation_and_actual_single_deletions(self):
        peer = sample()['windows'][0]['peers'][0]
        (_, packets), = initial_windows(peer)
        for pool in calibration()[:2]:
            result = evaluate(profile(packets), pool)
            self.assertAlmostEqual(sum(result['contributions'].values()), result['web']-result['tunnel'], places=5)
            self.assertAlmostEqual(sum(result['groups'].values()), result['web']-result['tunnel'], places=5)
            self.assertEqual(result['verdict'], behavioral_evidence('tcp', packets, pool.values())['verdict'])
            changes = {}
            for i in pool:
                v = behavioral_evidence('tcp', packets, [r for k, r in pool.items() if k != i])['verdict']
                if v != result['verdict']:
                    changes[i] = v
            self.assertEqual(changes, {r['index']: r['verdict'] for r in result['changed']})
            self.assertEqual(result['exclusions'], len(pool))

    def test_inconclusive_is_not_a_correct_control(self):
        audit = held_out()
        self.assertEqual(audit['legacy'], {'inconclusive': 31})
        self.assertEqual(audit['full'], {'possible_tunnel': 24, 'inconclusive': 7})
        self.assertEqual(audit['robust'], {'inconclusive': 31})
        cal = calibration()[2]
        self.assertEqual(cal['full'], {'web': 8, 'tunnel': 9})
        self.assertEqual(cal['oversized'], 14)

    def test_replay_report_and_older_service(self):
        original = sample()
        new = dict(original, utc=original['utc']+10, id='second', reconnect=dict(original['reconnect']))
        new['reconnect']['diagnostics'] = dict(state='available', omitted=0, events=[
            dict(connection=1, role='main', reason='session', at_ms=8, tcp_ms=1, attempt=1)])
        pair = compare(summarize(new), summarize(original))
        self.assertEqual(pair['roles'], [None, ['main']])
        self.assertEqual(pair['shapes']['n'], [1, 1])
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'test.db')) as db:
            for run in (original, new):
                db.put(run, summarize(run))
            text = publish(db).read_text('utf-8')
            self.assertIn('основной', text)
            self.assertIn('начало сеанса', text)
            self.assertIn('Вклад признаков', text)
            self.assertIn('предыдущего подключения', text)


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.event = dict(role='udp', reason='udp_demand', startMs=100055, port=49123, attempt=1,
                          tcpUs=25023, unrelated='private')
        self.links = {1: 49123, 2: 49124}
        self.rows = [dict(connection=1, syn_ms=57), dict(connection=2, syn_ms=56)]

    def join(self, *events):
        return betty.correlate(dict(events=events and list(events), omitted=0), self.links, self.rows, 100)

    def test_join_requires_unique_time_and_port(self):
        result = self.join(self.event)
        row, = result['events']
        self.assertEqual((row['connection'], row['role'], row['tcp_ms']), (1, 'udp', 25.023))
        for secret in ('private', '49123', '100055', 'port'):
            self.assertNotIn(secret, json.dumps(result))
        for bad in (dict(self.event, startMs=100800), dict(self.event, port=49999)):
            self.assertIsNone(self.join(bad)['events'][0]['connection'])
        self.assertTrue(all(x['connection'] is None for x in self.join(self.event, self.event)['events']))
        self.links[2] = 49123
        self.assertIsNone(self.join(self.event)['events'][0]['connection'])

    def test_invalid_or_absent_events_do_not_leak_or_break_reports(self):
        for snapshot, state in ((None, 'unsupported'), ({}, 'unavailable'),
                               (dict(events=[dict(self.event, role='secret')], omitted=0), 'unavailable')):
            links = self.links.copy()
            with patch.object(betty, 'dial_snapshot', return_value=snapshot):
                result = betty.diagnostics(10, links, dict(connect_utc=100, connections=self.rows))
            self.assertEqual(result, dict(state=state, events=[]))
            self.assertFalse(links)

    def test_sensor_mapping_is_separate_from_windows(self):
        from trial_capture import Capture
        cap = Capture()
        cap.stopping = True
        data = sample()['windows'][0]
        with patch('trial_capture.message', side_effect=[('links', [[1,49123]]), ('final', data), ('closed', None)]):
            cap.receive()
        self.assertEqual(cap.links, {1:49123})
        self.assertNotIn('49123', json.dumps(cap.windows))
        self.assertIsNone(cap.reason)

    @unittest.skipUnless(sys.platform == 'win32', 'local Windows named pipe')
    def test_native_channel_with_synthetic_sensor(self):
        import trial_capture as ipc
        from trial_network import Target

        @contextmanager
        def fake_stream(address, consume, **kwargs):
            syn = bytearray(segment(100, flags=2))
            syn[20:22] = (49123).to_bytes(2, 'big')
            consume(bytes(syn), 0, time.monotonic_ns())
            yield []

        def launch(nonce, token, elevate):
            threading.Thread(target=ipc.worker, args=(nonce, token), daemon=True).start()

        cap = ipc.Capture()
        with (patch('pktmon.stream', fake_stream), patch('pktmon.interface_identity', return_value=('nic',)),
              patch('pktmon.adapter_kind', return_value='physical'), patch.object(ipc, 'launch', launch),
              patch.object(Target, 'verify', return_value={49000})):
            try:
                cap.start(GATEWAY, 5, reconnect=True)
                self.assertTrue(cap.ready(), cap.reason)
                deadline = time.monotonic()+7
                while not cap.windows and cap.ready() and time.monotonic() < deadline:
                    time.sleep(.05)
            finally:
                cap.stop()
        self.assertIsNone(cap.reason)
        self.assertEqual([w['boundary'] for w in cap.windows], ['opening', 'stopped'])
        self.assertEqual(cap.links, {1:49123})
        self.assertNotIn('49123', json.dumps(cap.windows))

    def test_service_events_remain_visible_without_capture(self):
        run = capture()
        run.update(capture='stream_lost', windows=[])
        run['reconnect']['diagnostics'] = dict(state='available', omitted=0, events=[
            dict(connection=None, role='udp', reason='udp_demand', at_ms=8, tcp_ms=1, attempt=1)])
        from trial_markdown import markdown
        text = markdown([summarize(run)])
        self.assertIn('запрос канала UDP', text)
        self.assertIn('потерян канал связи с сенсором', text)

    def test_sensor_reports_the_local_port_on_a_separate_channel_only(self):
        @contextmanager
        def fake_stream(address, consume, **kwargs):
            syn = bytearray(segment(100, flags=2))
            syn[20:22] = (49123).to_bytes(2, 'big')
            consume(bytes(syn), 0, time.monotonic_ns())
            stop.set()
            yield []

        for enabled in (False, True):
            stop = threading.Event()
            received = {}
            with patch('pktmon.stream', fake_stream):
                sensor.collect(LOCAL, REMOTE, stop, received.__setitem__, purpose='gateway',
                               tcp_port=4433, previous_ports=[41234], link_ports=enabled)
            self.assertEqual(received.get('links'), [(1, 49123)] if enabled else None)
            self.assertNotIn('49123', json.dumps(received['final']))

    def test_post_opening_counts_are_interval_only(self):
        run = sample()
        run['profile'] = 'short'
        first = run['windows'][0]
        peer = first['peers'][0]
        flow = peer['flows'][0]
        flow['activity'] = [[0, 900, 800]]
        tail = dict(flow, activity=[[0, 12, 16], [1, 15, 21]])
        run['windows'].append(dict(first, utc=first['utc']+5, boundary='stopped',
                                   peers=[dict(peer, flows=[tail])]))
        after = summarize(run)['opening']['continuation']
        self.assertEqual(after['unique'], 64)
        self.assertEqual(after['flows'][0]['bins'], 2)
        run['windows'][1]['unknown_length'] = 1
        self.assertIsNone(summarize(run)['opening']['continuation'])


class BrowserTests(unittest.TestCase):
    def test_no_direct_probe_when_betty_is_on_or_confirmation_missing(self):
        with (patch('sensor.adapters', return_value=[('Betty','192.0.2.1')]),
              patch('socket.gethostbyname') as dns, patch.object(browser, 'visit') as visit,
              patch.object(browser.ctypes, 'windll', create=True) as dll):
            dll.shell32.IsUserAnAdmin.return_value = 0
            with self.assertRaisesRegex(ValueError, 'Betty'):
                browser.collect(None, 'both', True)
            with patch.object(sys, 'argv', ['trial.py','browser-control']), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    trial.main()
            dns.assert_not_called()
            visit.assert_not_called()

    def test_only_qualified_connections_and_anonymous_retention(self):
        w = sample()['windows'][0]
        ready = browser.eligible([w], {1:49123}, {49123})
        self.assertEqual(len(ready), 1)
        for bad in ('missed', 'offloaded', 'invalid', 'failed'):
            self.assertFalse(browser.eligible([dict(w, **{bad:1})], {1:49123}, {49123}))
        self.assertFalse(browser.eligible([w], {1:49123}, {49124}))
        self.assertFalse(browser.eligible([w], {1:49123,2:49123}, {49123}))
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'test.db')) as db:
            db.add_controls('unit', 'edge', ready)
            self.assertEqual(browser.audit(db)['edge']['n'], 1)
            self.assertFalse(list(db.list()))
            raw, = db.db.execute('SELECT profiles FROM browser_controls').fetchone()
            self.assertNotIn('49123', raw)
            self.assertNotIn('private.example', raw)
            with patch('trial_store.time.time', return_value=time.time()+RETENTION+10):
                db.prune()
            self.assertFalse(list(db.controls()))
