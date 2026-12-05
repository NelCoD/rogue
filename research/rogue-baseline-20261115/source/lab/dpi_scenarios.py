#!/usr/bin/env python3
"""Run a serialized DPI scenario suite on the local laboratory dashboard.

The server owns state changes, report persistence and restoration. If this
client is interrupted or loses the HTTP connection, the server may continue
working; do not automatically retry the request.
"""
import argparse
import json
import os
import random
import sys
import urllib.request

BLACKHOLE_MS = 350
CONTROL_SNI = 'localhost'
NONMATCHING_SNI = 'nonmatching.invalid'
NONMATCHING_FP = '0' * 64


def build_cases(seed, repeats):
    """Same seed yields the same scenario order, not the same network timings."""
    scenarios = ('pass', 'sni_target', 'sni_control', 'sni_blackhole',
                 'fingerprint_target', 'fingerprint_control')
    cases = [{'scenario': scenario, 'kind': kind, 'repetition': n + 1}
             for scenario in scenarios for kind in ('vpn', 'https')
             for n in range(repeats)]
    random.Random(seed).shuffle(cases)
    return cases


def mode_for(scenario, fingerprint):
    return {
        'pass': {'mode': 'pass'},
        'sni_target': {'mode': 'sni_block', 'blocked_sni': [CONTROL_SNI]},
        'sni_control': {'mode': 'sni_block', 'blocked_sni': [NONMATCHING_SNI]},
        'sni_blackhole': {'mode': 'sni_blackhole', 'blocked_sni': [CONTROL_SNI],
                          'blackhole_ms': BLACKHOLE_MS},
        'fingerprint_target': {'mode': 'tls_fingerprint_block',
                               'blocked_fingerprints': [fingerprint]},
        'fingerprint_control': {'mode': 'tls_fingerprint_block',
                                'blocked_fingerprints': [NONMATCHING_FP]},
    }[scenario]


def classify(case, response, fingerprint):
    """Unknown is distinct from false and never accepted as a successful check."""
    obs = response.get('observer')
    row = {**case, 'reported_outcome': response.get('outcome'),
           'application_outcome': response.get('application_outcome'),
           'application_duration_ms': response.get('session_duration_ms'),
           'observation': 'missing', 'observed_action': None,
           'expected_action': None, 'passed': False}
    if not isinstance(obs, dict):
        return row
    row['observed_action'] = obs.get('action')
    row['rule_version'] = obs.get('rule_version')
    row['observer_duration_ms'] = obs.get('duration_ms')
    row['tls_fingerprint'] = obs.get('tls_fingerprint')
    row['sni_present'] = obs.get('sni_present')
    row['ech_extension'] = obs.get('ech_extension')
    scenario = case['scenario']
    if scenario in ('sni_target', 'sni_control', 'sni_blackhole'):
        # For these built-in workloads the only offered SNI is localhost.
        # A missing/invalid hello is unknown, not a negative match.
        if obs.get('sni_present') is not True:
            row['observation'] = 'unknown'
            return row
        expected = {'sni_target': 'blocked', 'sni_control': 'pass',
                    'sni_blackhole': 'blackhole'}[scenario]
    elif scenario in ('fingerprint_target', 'fingerprint_control'):
        current = obs.get('tls_fingerprint')
        if (not isinstance(current, str) or len(current) != 64 or
                any(c not in '0123456789abcdef' for c in current)):
            row['observation'] = 'unknown'
            return row
        needle = fingerprint if scenario == 'fingerprint_target' else NONMATCHING_FP
        expected = 'blocked' if current == needle else 'pass'
    else:
        expected = 'pass'
    row.update(observation='known', expected_action=expected)
    # /single may reclassify outcome using the observer event; require the
    # independent, unmodified application outcome instead. Missing means fail.
    # A blackhole error can be EOF or timeout, not a packet-loss measurement.
    app_ok = response.get('application_outcome') == ('success' if expected == 'pass' else 'error')
    duration = obs.get('duration_ms')
    blackhole_ok = (expected != 'blackhole' or
                    isinstance(duration, (int, float)) and duration >= BLACKHOLE_MS)
    row['passed'] = obs.get('action') == expected and app_ok and blackhole_ok
    return row


def summarize(rows):
    summary = {}
    for row in rows:
        key = row['scenario'] + '/' + row['kind']
        group = summary.setdefault(key, {'total': 0, 'known': 0, 'unknown': 0,
                                         'missing': 0, 'blocked': 0,
                                         'blackhole': 0, 'pass': 0,
                                         'other_action': 0, 'checks_passed': 0})
        group['total'] += 1
        group[row['observation']] += 1
        action = row['observed_action']
        if row['observation'] != 'missing':
            group[action if action in ('blocked', 'blackhole', 'pass') else 'other_action'] += 1
        group['checks_passed'] += bool(row['passed'])
    return summary


def coverage(summary):
    # The learned signature can vary across connections (for example GREASE).
    # Do not report a successful fingerprint exercise if nothing matched it.
    return {
        'fingerprint_target_vpn_blocked': summary.get('fingerprint_target/vpn', {}).get('blocked', 0),
        'fingerprint_control_vpn_passed': summary.get('fingerprint_control/vpn', {}).get('pass', 0),
        'fingerprint_control_https_passed': summary.get('fingerprint_control/https', {}).get('pass', 0),
    }


def run_cases(post, seed, repeats, rows=None, on_reference=None, on_row=None):
    if rows is None:
        rows = []
    post('/mode', {'mode': 'pass'})
    reference = post('/single', {'kind': 'vpn', 'variant': 'baseline'})
    observer = reference.get('observer') or {}
    fingerprint = observer.get('tls_fingerprint')
    if (reference.get('outcome') != 'success' or reference.get('application_outcome') != 'success'
            or observer.get('action') != 'pass'
            or not isinstance(fingerprint, str) or len(fingerprint) != 64
            or any(c not in '0123456789abcdef' for c in fingerprint)
            or fingerprint == NONMATCHING_FP):
        raise RuntimeError('reference VPN probe failed or had no usable DPI fingerprint')
    if on_reference is not None:
        on_reference(fingerprint)
    for case in build_cases(seed, repeats):
        post('/mode', mode_for(case['scenario'], fingerprint))
        response = post('/single', {'kind': case['kind'], 'variant': 'baseline'})
        row = classify(case, response, fingerprint)
        rows.append(row)
        if on_row is not None:
            on_row(row)
    return fingerprint, rows



def make_post(port):
    root = 'http://127.0.0.1:' + str(port)
    def post(path, data):
        request = urllib.request.Request(root + path, data=json.dumps(data).encode(),
                                         headers={'Content-Type': 'application/json', 'Origin': root})
        with urllib.request.urlopen(request, timeout=3650) as response:
            return json.load(response)
    return post


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=20261114)
    parser.add_argument('--repeats', type=int, default=2)
    args = parser.parse_args(argv)
    if not 1 <= args.repeats <= 20:
        parser.error('--repeats must be between 1 and 20')
    try:
        port = int(os.environ.get('LAB_DASHBOARD_PORT', '8765'))
        if not 1 <= port <= 65535:
            raise ValueError()
    except ValueError:
        parser.error('LAB_DASHBOARD_PORT must be a port number')
    try:
        result = make_post(port)('/dpi-scenarios', {'seed': args.seed, 'repeats': args.repeats})
        if not isinstance(result, dict):
            raise ValueError('invalid server response')
    except KeyboardInterrupt:
        print('Запрос прерван: сервер может продолжать испытание; не повторяйте запрос автоматически.', file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        print('Ошибка связи или ответа (' + type(exc).__name__ + '): сервер может продолжать испытание; не повторяйте запрос автоматически.', file=sys.stderr)
        return 1
    print(json.dumps({k: v for k, v in result.items() if k != 'sessions'}, ensure_ascii=False, indent=2))
    return 0 if result.get('status') == 'ok' else 1


if __name__ == '__main__':
    sys.exit(main())
