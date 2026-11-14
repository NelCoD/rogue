import contextlib
import io
import json
import unittest
from unittest.mock import patch

import dpi_scenarios as ds


FP = 'a' * 64
OTHER = 'b' * 64


def response(action, outcome, fingerprint=FP, sni=True, duration=400):
    return {'outcome': outcome, 'application_outcome': 'error' if outcome == 'blocked' else outcome,
            'session_duration_ms': duration,
            'observer': {'action': action, 'tls_fingerprint': fingerprint,
                         'sni_present': sni, 'ech_extension': False,
                         'duration_ms': duration}}


class DPIScenarioTests(unittest.TestCase):
    def test_seed_preserves_order_and_balances_controls(self):
        cases = ds.build_cases(42, 2)
        self.assertEqual(cases, ds.build_cases(42, 2))
        self.assertNotEqual(cases, ds.build_cases(43, 2))
        self.assertEqual(len(cases), 24)
        for scenario in {x['scenario'] for x in cases}:
            self.assertEqual(sum(x['scenario'] == scenario and x['kind'] == 'https' for x in cases), 2)
            self.assertEqual(sum(x['scenario'] == scenario and x['kind'] == 'vpn' for x in cases), 2)

    def test_missing_and_unknown_never_pass(self):
        case = {'scenario': 'sni_control', 'kind': 'https', 'repetition': 1}
        missing = ds.classify(case, {'outcome': 'success'}, FP)
        unknown = ds.classify(case, response('pass', 'success', sni=None), FP)
        self.assertEqual(missing['observation'], 'missing')
        self.assertEqual(unknown['observation'], 'unknown')
        self.assertFalse(missing['passed'])
        self.assertFalse(unknown['passed'])
        totals = ds.summarize([missing, unknown])['sni_control/https']
        self.assertEqual((totals['total'], totals['missing'], totals['unknown'], totals['checks_passed']), (2, 1, 1, 0))

    def test_blackhole_requires_observer_action_duration_and_application_failure(self):
        case = {'scenario': 'sni_blackhole', 'kind': 'vpn', 'repetition': 1}
        self.assertTrue(ds.classify(case, response('blackhole', 'error'), FP)['passed'])
        self.assertFalse(ds.classify(case, response('blackhole', 'success'), FP)['passed'])
        self.assertFalse(ds.classify(case, response('blackhole', 'error', duration=20), FP)['passed'])
        self.assertFalse(ds.classify(case, response('blocked', 'error'), FP)['passed'])

    def test_reported_block_does_not_override_application_success_or_missing(self):
        case = {'scenario': 'sni_target', 'kind': 'vpn', 'repetition': 1}
        item = response('blocked', 'blocked')
        self.assertTrue(ds.classify(case, item, FP)['passed'])
        item['application_outcome'] = 'success'
        self.assertFalse(ds.classify(case, item, FP)['passed'])
        del item['application_outcome']
        row = ds.classify(case, item, FP)
        self.assertFalse(row['passed'])
        self.assertIsNone(row['application_outcome'])
        self.assertEqual(row['reported_outcome'], 'blocked')

    def test_fingerprint_verifies_observed_value_not_group_label(self):
        case = {'scenario': 'fingerprint_target', 'kind': 'https', 'repetition': 1}
        self.assertTrue(ds.classify(case, response('blocked', 'blocked', FP), FP)['passed'])
        self.assertTrue(ds.classify(case, response('pass', 'success', OTHER), FP)['passed'])
        self.assertFalse(ds.classify(case, response('blocked', 'blocked', OTHER), FP)['passed'])
        self.assertEqual(ds.classify(case, response('pass', 'success', None), FP)['observation'], 'unknown')
        self.assertEqual(ds.classify(case, response('pass', 'success', 'z' * 64), FP)['observation'], 'unknown')

    def test_orchestration_uses_reference_and_reports_each_row(self):
        active = {}
        def post(path, data):
            if path == '/mode':
                active.clear(); active.update(data)
                return dict(active)
            mode = active['mode']
            if mode == 'sni_block':
                action = 'blocked' if active['blocked_sni'] == [ds.CONTROL_SNI] else 'pass'
            elif mode == 'sni_blackhole':
                action = 'blackhole'
            elif mode == 'tls_fingerprint_block':
                action = 'blocked' if FP in active['blocked_fingerprints'] else 'pass'
            else:
                action = 'pass'
            return response(action, 'success' if action == 'pass' else 'error')
        observed = []
        fingerprint, rows = ds.run_cases(post, seed=42, repeats=1, on_row=observed.append)
        self.assertEqual(fingerprint, FP)
        self.assertEqual(len(rows), 12)
        self.assertTrue(all(row['passed'] for row in rows))
        self.assertTrue(all(ds.coverage(ds.summarize(rows)).values()))
        self.assertEqual(observed, rows)

    def test_reference_without_fingerprint_fails_closed(self):
        with self.assertRaises(RuntimeError):
            ds.run_cases(lambda path, data: {} if path == '/mode' else {'outcome': 'success'}, 1, 1)

    def test_fingerprint_coverage_cannot_be_credited_without_a_match(self):
        case = {'scenario': 'fingerprint_target', 'kind': 'vpn', 'repetition': 1}
        row = ds.classify(case, response('pass', 'success', OTHER), FP)
        self.assertTrue(row['passed'])
        self.assertEqual(ds.coverage(ds.summarize([row]))['fingerprint_target_vpn_blocked'], 0)

    def test_partial_rows_remain_available_after_api_error(self):
        calls = 0
        rows, learned = [], []
        def post(path, data):
            nonlocal calls
            if path == '/mode':
                return data
            calls += 1
            if calls == 3:
                raise OSError('connection closed')
            return response('pass', 'success')
        with self.assertRaises(OSError):
            ds.run_cases(post, 42, 1, rows=rows, on_reference=learned.append)
        self.assertEqual(learned, [FP])
        self.assertEqual(len(rows), 1)

    def test_client_calls_single_endpoint_and_checks_status(self):
        calls = []
        def post(path, data):
            calls.append((path, data))
            return {'status': 'ok', 'sessions': [1], 'summary': {'ok': True}}
        output = io.StringIO()
        with patch.object(ds, 'make_post', return_value=post), contextlib.redirect_stdout(output):
            self.assertEqual(ds.main(['--seed', '42', '--repeats', '1']), 0)
        self.assertEqual(calls, [('/dpi-scenarios', {'seed': 42, 'repeats': 1})])
        self.assertNotIn('sessions', json.loads(output.getvalue()))
        for status in ('fail', 'incomplete'):
            with self.subTest(status=status), patch.object(ds, 'make_post', return_value=lambda *a: {'status': status}), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ds.main(['--repeats', '1']), 1)

    def test_client_does_not_retry_interruption_or_disconnection(self):
        for exception, code in ((KeyboardInterrupt(), 130), (OSError('disconnected'), 1)):
            calls = []
            def post(*args):
                calls.append(args)
                raise exception
            error = io.StringIO()
            with self.subTest(code=code), patch.object(ds, 'make_post', return_value=post), contextlib.redirect_stderr(error):
                self.assertEqual(ds.main(['--repeats', '1']), code)
            self.assertEqual(len(calls), 1)
            self.assertIn('сервер может продолжать', error.getvalue())
            self.assertIn('не повторяйте', error.getvalue())

    def test_row_callback_is_called_after_each_row_before_next_probe(self):
        events = []
        def post(path, data):
            events.append(path)
            if path == '/mode':
                return data
            return response('pass', 'success')
        def on_row(row):
            events.append('row')
            raise RuntimeError('simulated report persistence failure')
        rows = []
        with self.assertRaises(RuntimeError):
            ds.run_cases(post, 42, 1, rows=rows, on_row=on_row)
        self.assertEqual(len(rows), 1)
        self.assertEqual(events, ['/mode', '/single', '/mode', '/single', 'row'])


if __name__ == '__main__':
    unittest.main()
