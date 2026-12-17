"""Calibration is offline, grouped and never changes the live rule."""
from collections import Counter
from contextlib import closing, nullcontext, redirect_stdout
from dataclasses import replace
import gzip
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sensor
import trial
import trial_browser
import trial_calibration as cal
from test_trial_diagnostics import sample
from traffic_detection.calibration import (Example, TUNNEL, WEB, UNKNOWN, fit, ensure_disjoint, metrics,
                                           qualified, predict, signature)
from traffic_detection.classify import DIRECTIONS, profile
from trial_report import summarize
from trial_store import Trials, RETENTION


def packets(size=100):
    return [dict(direction=DIRECTIONS[i%2], tcp_flags=dict(syn=i < 2, ack=i > 0),
                 capture_elapsed_ns=i*1000000, ip_bytes=size) for i in range(32)]


def row(size, truth=WEB, project=None):
    project = project or str(size)
    return Example(project, project, 'test', truth, profile(packets(size)))


def recorded():
    run = sample()
    run['reconnect'].update(verified_ms=123, diagnostics=dict(state='available', omitted=0, events=[
        dict(connection=1, role='main', reason='session', at_ms=8, tcp_ms=1, attempt=1)]))
    return run


class Rules(unittest.TestCase):
    def test_strict_window_and_exact_boundary(self):
        p = packets()
        p[-1]['capture_elapsed_ns'] = 5_000_000_000
        self.assertIsNone(qualified(p+[{}])[1])
        self.assertEqual(qualified(p[:-1])[1], 'short')
        p[-1]['capture_elapsed_ns'] += 1
        self.assertEqual(qualified(p)[1], 'slow_window')
        for index, field, reason in [(0, dict(tcp_flags={'syn': True, 'ack': True}), 'opening'),
                                     (1, dict(tcp_flags={'syn': True}), 'opening'),
                                     (2, dict(ip_bytes=1501), 'oversize'),
                                     (3, dict(ip_bytes=None), 'invalid'),
                                     (4, dict(capture_elapsed_ns=1), 'invalid')]:
            p = packets()
            p[index].update(field)
            self.assertEqual(qualified(p)[1], reason)

    def test_inconclusive_is_not_a_correct_negative(self):
        m = metrics([(row(110), UNKNOWN), (row(90, TUNNEL), UNKNOWN)])
        self.assertEqual(m['coverage_pct'], 0)
        self.assertEqual(m['missed_tunnel_pct'], 100)
        for k in ('accuracy_decided_pct', 'fpr_decided_pct', 'fnr_decided_pct', 'precision_pct'):
            self.assertIsNone(m[k])
        self.assertIsNone(metrics([])['web_projects_alerted']['wilson95_pct'])
        self.assertEqual(predict((.01, .01), .03, .6), UNKNOWN)
        self.assertEqual(predict((.01, float('inf')), .03, .6), UNKNOWN)
        self.assertEqual(predict((.03, .05), .03, .6), TUNNEL)
        self.assertEqual(predict((.05, .0301), .03, .6), UNKNOWN)

    def test_errors_by_class_and_session(self):
        web = row(120)
        vpn = row(80, TUNNEL)
        m = metrics([(web, TUNNEL), (web, TUNNEL), (web, WEB), (web, UNKNOWN),
                     (vpn, WEB), (vpn, UNKNOWN), (vpn, TUNNEL)])
        self.assertEqual((m['tp'], m['tn'], m['fp'], m['fn']), (1, 1, 2, 1))
        self.assertEqual((m['fpr_decided_pct'], m['alert_web_pct']), (66.67, 50))
        self.assertEqual((m['fnr_decided_pct'], m['missed_tunnel_pct']), (50, 66.67))
        self.assertEqual(m['web_projects_alerted']['count'], 1)
        self.assertEqual(m['tunnel_projects_missed']['count'], 0)

    def test_no_project_or_feature_leakage(self):
        with self.assertRaises(ValueError):
            ensure_disjoint([row(100)], [row(100, TUNNEL, 'different-id')])
        with self.assertRaises(ValueError):
            ensure_disjoint([row(100)], [row(120, TUNNEL, '100')])
        rows = [row(n, TUNNEL) for n in [200, 201, 202]]+[row(n) for n in [80, 81, 82]]
        self.assertIsNone(fit(rows[:-1]))
        self.assertEqual(fit(rows), fit(rows[::-1]))
        with self.assertRaises(ValueError):
            fit(rows+[row(82, WEB, 'duplicate')])

    def test_windows_holdout_never_trains_and_allows_no_overlap(self):
        rows = [row(n, TUNNEL) for n in [200, 201, 202]]+[row(n) for n in [80, 81, 82]]
        test = [row(203, TUNNEL, 'x'), row(84, WEB, 'y')]
        with patch.object(cal, 'held_out', side_effect=lambda key: key in ('x', 'y')):
            self.assertEqual(cal.local_fit(rows+test[:1])['status'], 'insufficient')
            result = cal.local_fit(rows+test)
            self.assertEqual(result['status'], 'experimental')
            self.assertEqual(result['config'], fit(rows))
            self.assertEqual(result['validation']['counts']['n'], 2)
            result2 = cal.local_fit(rows+[row(150, TUNNEL, 'x'), test[1]])
            self.assertEqual(result2['config'], result['config'])
            self.assertEqual(cal.local_fit(rows+[row(201, TUNNEL, 'x'), test[1]])['status'], 'overlap')

    def test_pinned_lab_split_and_generalization(self):
        bench = cal.lab()
        self.assertEqual(bench['data']['captures'], 60)
        self.assertEqual((bench['train']['n'], bench['train']['groups'], bench['config']['folds']), (44, 8, 7))
        self.assertEqual((bench['config']['limit'], bench['config']['margin']), (.03, .6))
        repeat = bench['repeat']['rules']
        self.assertEqual((repeat['full']['fp'], repeat['full']['web']), (24, 29))
        self.assertEqual(repeat['robust']['coverage_pct'], 0)
        self.assertEqual(repeat['matched'], repeat['candidate'])
        c = repeat['candidate']
        self.assertEqual((c['tp'], c['tn'], c['uncertain_web']), (15, 28, 1))
        self.assertEqual(c['web_projects_alerted']['wilson95_pct'], [0, 32.44])
        apps = bench['apps']['rules']
        self.assertEqual((apps['matched']['tp'], apps['candidate']['tp']), (7, 6))
        self.assertEqual(apps['candidate']['uncertain_web'], 367)
        self.assertIsNone(apps['candidate']['fpr_decided_pct'])
        self.assertEqual(apps['candidate']['coverage_pct'], 1.58)
        reasons = bench['apps']['candidate_abstentions']
        self.assertEqual(reasons[WEB]['outside_reference_range'], 367)
        self.assertEqual(sum(reasons[TUNNEL].values()), apps['candidate']['uncertain_tunnel'])

    def test_old_controls_are_the_same_recordings_not_new_evidence(self):
        from trial_audit import cases, initial_windows
        groups, _ = cal.load_benchmark(cal.BENCHMARK)
        old = [qualified(p) for _, label, peer, _ in cases() if label.startswith('https/')
               for _, p in initial_windows(peer)]
        self.assertEqual(Counter(reason for _, reason in old), {None: 29, 'slow_window': 2})
        self.assertEqual(Counter(signature(p) for p, why in old if not why),
                         Counter(signature(x.shape) for x in groups['repeat'] if x.truth == WEB))

    def test_corrupt_lab_cannot_silently_change_scores(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'test.gz'
            path.write_bytes(gzip.compress(b'{}'))
            with self.assertRaisesRegex(ValueError, 'контрольная сумма'):
                cal.load_benchmark(path)


class Local(unittest.TestCase):
    def test_requires_a_verified_unique_join(self):
        run = recorded()
        examples, reason = cal.tunnel_samples(run, Counter())
        self.assertIsNone(reason)
        self.assertEqual([(x.source, x.truth) for x in examples], [('main', TUNNEL)])
        d = run['reconnect']['diagnostics']
        d['events'] *= 2
        skipped = Counter()
        self.assertFalse(cal.tunnel_samples(run, skipped)[0])
        self.assertEqual(skipped['unmatched'], 2)
        d['omitted'] = 1
        self.assertEqual(cal.tunnel_samples(run, Counter())[1], 'diagnostics')
        for key, value in [('sensor_version', 0), ('filtered', False), ('missed', 1), ('offloaded', 1),
                           ('adapter', 'virtual'), ('boundary', 'stopped')]:
            run = recorded()
            run['windows'][0][key] = value
            self.assertEqual(cal.tunnel_samples(run, Counter())[1], 'sensor')
        self.assertEqual(cal.tunnel_samples(sample(), Counter())[1], 'capture')

    def test_group_browsers_and_keep_legacy_controls_auditable(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'db')) as store:
            store.add_controls('old', 'chrome', [row(99).shape])
            for name, n in [('chrome', 100), ('edge', 120)]:
                store.add_controls(name, name, [row(n).shape], session='same', sensor_version=sensor.SENSOR_VERSION)
            self.assertEqual(trial_browser.audit(store)['chrome']['n'], 2)
            local = cal.windows(store)
            self.assertEqual(local['excluded_tcp']['unversioned_browser'], 1)
            self.assertEqual(local['fixed']['counts']['web_groups'], 1)
            self.assertEqual(local['fixed']['counts']['n'], 2)
            self.assertEqual({local['experiment'][k]['n'] for k in ('train', 'test')}, {0, 2})
            self.assertIsNone(local['experiment']['config'])

    def test_calibrate_cli_no_network_and_no_local_identifiers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'db'
            with closing(Trials(path)) as store:
                run = recorded()
                run['id'] = 'unique-test-session-id'
                store.put(run, summarize(run))
                report = store.calibration_path
            with (patch.object(sys, 'argv', ['trial.py', 'calibrate', '--json']),
                  patch.object(trial, 'Trials', side_effect=lambda: Trials(path)),
                  patch.object(trial, 'exclusive', return_value=nullcontext()),
                  patch.object(trial, 'discover') as discover, patch.object(trial_browser, 'collect') as collect,
                  patch('socket.getaddrinfo') as lookup, patch('socket.socket') as sock,
                  redirect_stdout(io.StringIO()) as stdout):
                self.assertEqual(trial.main(), 0)
                for call in (discover, collect, lookup, sock):
                    call.assert_not_called()
            text = stdout.getvalue()
            local = json.loads(text)['windows']
            self.assertIsNone(local['fixed']['rules']['legacy']['fpr_decided_pct'])
            self.assertEqual(local['fixed']['counts']['tunnel_groups'], 1)
            self.assertEqual(local['experiment']['status'], 'insufficient')
            md = report.read_text(encoding='utf-8')
            for token in ('private.example', run['id'], '49123', 'connect_utc'):
                self.assertNotIn(token, text+md)
            self.assertIn('Недостаточно сеансов', md)
            with closing(Trials(path)) as store, patch('trial_store.time.time', return_value=time.time()+RETENTION+5):
                store.prune()
                self.assertFalse(report.exists())

    def test_no_history_required_and_foreign_file_protected(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'db')) as store:
            self.assertEqual(cal.publish(store)['windows']['fixed']['counts']['n'], 0)
            store.calibration_path.write_text('user data', encoding='utf-8')
            with self.assertRaises(ValueError):
                cal.publish(store)
            self.assertEqual(store.calibration_path.read_text(encoding='utf-8'), 'user data')
