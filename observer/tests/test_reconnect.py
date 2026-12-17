"""Reconnection lifecycle tests with inert service, clock and synthetic TCP segments."""
from contextlib import closing, contextmanager, redirect_stdout, redirect_stderr
from dataclasses import replace
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import trial
import trial_betty as betty
from trial_capture import Capture
from trial_audit import control_shapes, opening_reference
from trial_markdown import markdown
from trial_network import Target, RouteError
from trial_report import summarize, compare, render
from trial_store import Trials
from report import opening_line
from traffic_detection.hello import NameGroups, ServerHello, display_name, RETRY
from test_observer import LOCAL, REMOTE
from test_tls_repetitions import connect, segment, length, hello, MS, ALERT
from test_tspu import window
from test_trial import run_data

ORIGINAL_PIPE = betty.pipe
CLIENT = hello(tls13=True)
ON = betty.Status('on', True, False, False)
OFF = betty.Status('off', False, False, False)
LOADING = betty.Status('loading', True, False, False)
GATEWAY = Target('betty', 'betty', '192.0.2.1', 42, '192.0.2.3', 'Ethernet', LOCAL, REMOTE, 4433, None)


def server(random=bytes(32), ext=None):
    if ext is None:
        ext = b'\x00\x2b\x00\x02\x03\x04\x00\x33\x00\x05\x00\x1d\x00\x01x'
    body = b'\x03\x03' + random + b'\0\x13\x01\0' + length(ext)
    return b'\x16\x03\x03' + length(b'\x02' + len(body).to_bytes(3, 'big') + body)


def capture(client=CLIENT, answer=None, *, t=10, ready=80, missed=0):
    w = window(tcp_port=4433)
    connect(w, at=t*MS)
    w.ingest(segment(100, payload=client), (t+2)*MS)
    if answer is None:
        answer = server()
    w.ingest(segment(100, True, payload=answer), (t+12)*MS)
    w.missed = missed
    r = run_data()
    r.update(profile='connect', planned=0, capture=None, windows=[w.snapshot(5000*MS)],
             reconnect=dict(connect_utc=w.utc, stop_ms=41, ready_ms=ready, attempts=1, restored=True))
    return r


class OpeningTests(unittest.TestCase):
    def test_selected_version_sni_clocks_and_privacy(self):
        data = capture()
        r = summarize(data)
        o = r['opening']
        self.assertEqual((o['coverage'], o['first_syn_ms'], o['cycle_ms']), ('observed', 10, 121))
        f, = o['connections']
        self.assertEqual((f['client_ms'], f['reply_ms'], f['delay_ms']), (2, 12, 10))
        self.assertEqual(f['selected_tls'], '1.3')
        self.assertEqual(f['cipher_suite'], '1301')
        self.assertTrue(f['sni'])
        self.assertEqual(f['sni_bytes'], len('private.example'))
        self.assertIn('ServerHello', render(r))
        self.assertIn('0x1301', markdown([r]))
        for value in (LOCAL, REMOTE, 'private.example', CLIENT.hex(), server().hex()):
            self.assertNotIn(value, json.dumps([r, data])+markdown([r])+render(r))

    def test_split_reordered_server_hello(self):
        raw = server()
        for split in range(1, len(raw)-5):
            wire = raw[:3]+length(raw[5:5+split])+raw[:3]+length(raw[5+split:])
            h = ServerHello(0xfffffffc)
            h.feed(3, wire[7:], 0, len(wire)-7, 5*MS)
            h.feed(0xfffffffc, wire[:7], 0, 7, 6*MS)
            self.assertEqual(h.report()['version'], '1.3')
            self.assertEqual(h.report()['at_ms'], 6)
            self.assertFalse(h.buf or h.seen)

    def test_sni_unknown_differs_from_absent(self):
        o = summarize(capture(client=hello(name=None, tls13=True)))['opening']
        self.assertFalse(o['connections'][0]['sni'])
        self.assertEqual(o['sni_absent'], 1)
        o = summarize(capture(client=CLIENT[:-2]))['opening']
        self.assertIsNone(o['connections'][0]['sni'])
        self.assertEqual(o['sni_unknown'], 1)
        self.assertNotEqual(o['coverage'], 'observed')

    def test_server_truncation_alert_retry_and_bad_version(self):
        contradictory = summarize(capture(client=hello()))
        conflict = contradictory['opening']
        self.assertEqual(conflict['coverage'], 'partial')
        self.assertTrue(conflict['connections'][0]['version_conflict'])
        self.assertFalse(conflict['connections'][0]['complete'])
        self.assertIn('без соответствующего предложения', render(contradictory))
        for answer in (server()[:-1], server(RETRY), ALERT, server(ext=b'\0\x2b\0\1x')):
            o = summarize(capture(answer=answer))['opening']
            self.assertIsNone(o['connections'][0]['selected_tls'])
            self.assertEqual(o['coverage'], 'partial')
        self.assertEqual(summarize(capture(answer=server(RETRY)))['opening']['connections'][0]['stage'],
                         'hello_retry_request')
        self.assertEqual(summarize(capture(answer=hello(True)))['opening']['connections'][0]['selected_tls'], '1.2')

    def test_no_old_or_late_connections_in_startup_verdict(self):
        for data in (capture(t=90), capture(missed=1), capture(t=76, ready=80)):
            self.assertNotEqual(summarize(data)['opening']['coverage'], 'observed')
        data = capture()
        data['reconnect']['connect_utc'] += 1
        self.assertEqual(summarize(data)['opening']['connections'], [])

    def test_closing_old_connection_does_not_count_as_reset(self):
        old = int.from_bytes(segment(100)[20:22], 'big')
        w = window(tcp_port=4433, previous_ports=[old])
        w.ingest(segment(100, True, flags=20), MS)
        w.ingest(segment(100, flags=17), 2*MS)
        self.assertEqual((w.packets, w.resets), (0, 0))
        w = w.rotate(5_000*MS)
        w.ingest(segment(100, True, flags=20), 5_001*MS)
        connect(w, at=5_002*MS)
        self.assertEqual((w.packets, w.resets), (2, 0))
        self.assertNotIn('previous_ports', json.dumps(w.snapshot(6_000*MS)))

    def test_only_explicit_live_output_may_show_dns_names(self):
        for reveal in (False, True):
            w = window()
            w.name_groups = NameGroups(reveal)
            connect(w)
            w.ingest(segment(100, payload=CLIENT), 2*MS)
            self.assertEqual(w.name_groups.names, {1:'private.example'} if reveal else None)
            self.assertNotIn('private.example', json.dumps(w.snapshot(100*MS)))
        for unsafe in ('secret\nname', '1.2.3.4', 'foo.bar\x1b', 'ü.example', 'x-'*40, 'a/b'):
            self.assertIsNone(display_name(unsafe))

    def test_comparison_keeps_reconnect_separate(self):
        a = capture()
        b = dict(a, id='other')
        d = compare(summarize(a), summarize(b))
        self.assertEqual(d['hello_delay_delta_ms'], 0)
        del b['reconnect']
        d = compare(summarize(a), summarize(b))
        self.assertEqual(d['reasons'], ['reconnect'])

    def test_reference_flows_are_distinct_from_host_decisions(self):
        self.assertEqual(control_shapes(), (31, 0))
        data = capture()
        w = data['windows'][0]
        w['boundary'] = 'opening'
        o = summarize(data)['opening']
        self.assertIsNone(o['reference'])  # Not enough packets for a full 32-packet comparison.
        packets = w['peers'][0]['packets']
        for i in range(32):
            packets.append(dict(packets[2+i%2], capture_elapsed_ns=(30+i)*MS))
        self.assertEqual(opening_reference([w], o)['n'], 1)
        self.assertIsNone(opening_reference([dict(w, offloaded=1)], o))
        self.assertIsNone(opening_reference([dict(w, boundary='minute')], o))
        packets[0]['tcp_flags']['syn'] = False
        self.assertIsNone(opening_reference([w], o))

    def test_gui_sni_prefers_complete_client_and_server_over_first_packet(self):
        w = window()
        connect(w)
        for pos, part in ((0,CLIENT[:32]), (32,CLIENT[32:])):
            w.ingest(segment(100, pos=pos, payload=part), (2+pos)*MS)
        w.ingest(segment(100, True, payload=server()), 50*MS)
        row = w.snapshot(100*MS)['peers'][0]['flows'][0]['tcp_progress']
        self.assertIsNone(row['tls']['server_name_extension'])
        line = opening_line(row['tls'], row['hello_features'], row['server_features'])
        self.assertIn('расширение SNI  видно', line)
        self.assertIn('TLS 1.3', line)
        self.assertNotIn('private.example', line)

    def test_connection_only_real_store_no_workload_and_live_name_is_transient(self):
        sample = capture()
        sensor = Mock(ready=Mock(return_value=True), epoch=time.time()-time.monotonic(),
                      windows=sample['windows'], names={1:'private.example'}, reason=None)
        fresh = Mock(verify=Mock(return_value={1}), counters=Mock(return_value={}), vpn='betty')
        def reconnect(target, initial, capture, record):
            record.update(sample['reconnect'])
            return fresh
        args = Mock(profile='connect', reconnect=True, label=None, capture='required', no_uac=True,
                    show_sni=True, json=True)
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'trial.db'
            with (patch.object(trial, 'exclusive'), patch.object(trial, 'Trials', return_value=Trials(path)),
                  patch.object(trial, 'Capture', return_value=sensor), patch.object(betty, 'preflight'),
                  patch.object(betty, 'reconnect', reconnect), patch.object(betty,'OBSERVE_SECONDS', .02),
                  patch.object(Target, 'verify', return_value={1}), patch.object(trial.work,'probe') as probe,
                  redirect_stdout(output), redirect_stderr(io.StringIO())):
                self.assertEqual(trial.execute(args, GATEWAY), 0)
                probe.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())['live_sni'], {'1':'private.example'})
            with closing(Trials(path)) as db:
                run, result = db.get()
                self.assertEqual(summarize(run), result)
                self.assertEqual(result['state'], 'complete')
                self.assertEqual(result['planned'], 0)
                self.assertNotIn('private.example', json.dumps([run, result]))
                self.assertNotIn('live_sni', result)
                text = db.report_path.read_text(encoding='utf-8')
                self.assertIn('без нагрузки', text)
                self.assertIn('1.3', text)
                self.assertNotIn('private.example', text)
            sensor.stop.assert_called_once()

    def test_broken_forwarding_console_is_not_fatal(self):
        with patch.object(sys, 'stderr') as console:
            console.write.side_effect = BrokenPipeError()
            trial.progress('restored')


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.record = {}
        self.clock = Mock()
        self.clock.monotonic.side_effect = lambda: self.t
        self.t = 0.
        self.clock.sleep.side_effect = lambda seconds: setattr(self, 't', self.t + seconds)
        self.sensor = Mock(epoch=100)
        self.sensor.ready.return_value = True
        self.fresh = replace(GATEWAY, index=77, source='192.0.2.9')
        self.sent = []
        self.open = 0

        @contextmanager
        def fake_pipe(pid):
            self.assertEqual(pid, 4)
            self.open += 1
            yield self.open
            self.open -= 1

        def exchange(handle, action, timeout=2):
            self.assertEqual(self.open, 2)
            self.sent.append(action)
            value = self.responses.pop(0)
            if isinstance(value, Exception):
                raise value
            return value

        self.responses = [OFF, LOADING]
        self.service = Mock(side_effect=[ON, LOADING, ON])
        self.discover = Mock(side_effect=[GATEWAY, self.fresh])
        for p in (patch.object(betty, 'time', self.clock), patch.object(betty, 'service_pid', return_value=4),
                  patch.object(betty, 'command', self.service), patch.object(betty, 'pipe', fake_pipe),
                  patch.object(betty, 'exchange', exchange), patch.object(betty, 'discover', self.discover),
                  patch.object(Target, 'verify', return_value={123})):
            p.start()
            self.addCleanup(p.stop)

    def cycle(self):
        return betty.reconnect(GATEWAY, (4,False), self.sensor, self.record)

    def test_status_is_minimal_and_strict(self):
        data = b'{"state":"on","running":true,"direct":false,"profiles":["secret"],"error":"secret"}'
        self.assertEqual(betty.decode(data), ON)
        for bad in (b'{}', data.replace(b'true', b'1'), b'{not_json'):
            with self.assertRaisesRegex(RouteError, 'betty_protocol'):
                betty.decode(bad)

    def test_two_preopened_verified_channels_and_new_route(self):
        self.assertEqual(self.cycle(), self.fresh)
        self.assertEqual(self.sent, ['disconnect','connect'])
        self.assertEqual(self.record['active_tcp'], 1)
        self.assertEqual(self.record['ready_ms'], 75)
        self.assertTrue(self.record['restored'])

    def test_no_disconnect_when_off_sharing_or_mode_changed(self):
        for status in (OFF, LOADING, replace(ON, sharing=True), replace(ON, direct=True)):
            self.service.side_effect = [status]
            with self.assertRaises(RouteError):
                self.cycle()
            self.assertEqual(self.sent, [])

    def test_active_sensor_required_before_disconnect(self):
        self.sensor.ready.return_value = False
        with self.assertRaisesRegex(RouteError, 'sensor_not_ready'):
            self.cycle()
        self.assertEqual(self.sent, [])

    def test_disconnecting_adapter_is_allowed_to_finish(self):
        self.responses = [LOADING, LOADING]
        self.service.side_effect = [ON, LOADING, OFF, ON]
        self.assertEqual(self.cycle(), self.fresh)
        self.assertEqual(self.sent, ['disconnect','connect'])

    def test_unavailable_second_handle_keeps_service_online(self):
        @contextmanager
        def unavailable():
            raise OSError
            yield
        first = betty.pipe(4)
        with patch.object(betty, 'pipe', side_effect=[first, unavailable()]), self.assertRaises(OSError):
            self.cycle()
        self.assertEqual(self.sent, [])

    def test_wrong_service_process_never_receives_any_command(self):
        win = Mock(FILE_FLAG_OVERLAPPED=1, GENERIC_READ=2, GENERIC_WRITE=4, CreateFile=Mock(return_value=6))
        api = Mock()
        api.GetNamedPipeServerProcessId.return_value = True  # pid output remains 0
        with (patch.dict('sys.modules', _winapi=win), patch.object(betty.ctypes, 'WinDLL',
              return_value=api, create=True), patch.object(betty, 'pipe', ORIGINAL_PIPE),
              self.assertRaisesRegex(RouteError, 'betty_identity')):
            with betty.pipe(4):
                self.fail('accepted invalid pid')
        win.WriteFile.assert_not_called()
        win.CloseHandle.assert_called_once_with(6)

    def test_connected_even_if_capture_lost(self):
        self.sensor.ready.side_effect = [True, False]
        with self.assertRaisesRegex(RouteError, 'sensor_lost'):
            self.cycle()
        self.assertEqual(self.sent, ['disconnect','connect'])
        self.assertTrue(self.record['restored'])

    def test_recover_after_both_pipe_replies_lost(self):
        self.responses = [TimeoutError(), BrokenPipeError()]
        self.service.side_effect = [ON, TimeoutError(), OFF, LOADING, ON]
        self.cycle()
        self.assertEqual(self.sent, ['disconnect','connect'])
        self.assertEqual([x.args[1] for x in self.service.call_args_list].count('connect'), 1)
        self.assertTrue(self.record['restored'])
        self.assertEqual(self.record['attempts'], 2)

    def test_only_one_retry_while_stopped(self):
        self.service.side_effect = [ON, OFF, LOADING, OFF]
        with self.assertRaisesRegex(RouteError, 'betty_restore'):
            self.cycle()
        self.assertEqual(self.record['attempts'], 2)
        self.assertEqual(self.sent.count('disconnect'), 1)

    def test_fail_closed_on_different_gateway(self):
        self.discover.side_effect = [GATEWAY, replace(self.fresh, peer='192.0.2.77')]
        with self.assertRaisesRegex(RouteError, 'betty_gateway_changed'):
            self.cycle()
        self.assertTrue(self.record['restored'])

    def test_real_clock_not_needed_for_timeout(self):
        self.service.side_effect = lambda *_: ON if not self.sent else LOADING
        with self.assertRaisesRegex(RouteError, 'betty_restore'):
            self.cycle()
        self.assertLess(self.t, 39)

    def test_no_capture_never_sends_command(self):
        args = Mock(profile='connect', reconnect=True, label=None, capture='required', no_uac=True, show_sni=False)
        sensor = Capture()
        sensor.reason = 'needs_admin'
        with (tempfile.TemporaryDirectory() as tmp, patch.object(trial, 'exclusive'),
              patch.object(trial, 'Trials', return_value=Trials(Path(tmp)/'test.db')),
              patch.object(trial, 'Capture', return_value=sensor), patch.object(sensor, 'start'),
              redirect_stderr(io.StringIO()), self.assertRaisesRegex(ValueError, 'needs_admin')):
            trial.execute(args, GATEWAY)
        self.assertEqual(self.sent, [])

    def test_counters_and_other_vpn_rejected_at_parse_time(self):
        for argv in (['connect','--capture','counters'], ['run','--vpn','other','--reconnect'],
                     ['run','--show-sni'], ['run','--recon'], ['connect','--id','old'],
                     ['run','--reconnect','--interface','other']):
            with (patch.object(sys, 'argv', ['trial',*argv]), redirect_stderr(io.StringIO()),
                  self.assertRaises(SystemExit)):
                trial.main()
