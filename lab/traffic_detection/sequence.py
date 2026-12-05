"""Describe early directed packets in saved paired Rogue and HTTPS/Xray captures."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
from statistics import median
import sys

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from traffic_detection import classify
from traffic_detection.explain import DIRECTION_FEATURES, dimensions
from traffic_detection.run import read
from traffic_detection.runtime import published_references

ARCHIVE = LAB.parent / 'research' / 'dpi-cycle-2-20261205'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prefix(sequences):
    agreed = []
    for column in zip(*sequences):
        if any(value != column[0] for value in column):
            break
        agreed.append(column[0])
    return agreed


def direction_contribution(signature, references):
    """Signed terms for the actual nearest full-profile reference of each class."""
    nearest = {}
    for kind in ('tunnel', 'web'):
        candidates = [r for r in references if r.kind == kind and r.transport == 'tcp']
        winner = min(candidates, key=lambda r: classify.distance(signature, r.profile)[0])
        nearest[kind] = dimensions(signature, winner.profile)
    result = {}
    for name in DIRECTION_FEATURES:
        _, weight, web_error = nearest['web'][name]
        _, _, tunnel_error = nearest['tunnel'][name]
        result[name] = weight * (web_error - tunnel_error)
    return result


def summarize(samples, references, digest):
    sessions = []
    prefixes = []
    terms = defaultdict(list)
    for label, capture in samples:
        if (len(capture['flows']) != 1 or capture['flows'][0]['transport'] != 'tcp'
                or capture['quality'] != 'no_known_capture_loss' or capture['phase_check'] != 'valid'
                or capture['kernel']['drops'] != 0):
            raise ValueError(f'{label}: requires one valid TCP flow')
        decision, = classify.inspect_capture(capture, references)
        if (decision != capture['vpn_detection']['flows'][0]
                or digest != capture['vpn_detection']['references_sha256']):
            raise ValueError(f'{label}: classifier replay or reference mismatch')
        packets = capture['packets'][:classify.WINDOW]
        sequence = [('C' if p['direction'] == 'client_to_server' else 'S', p['ip_bytes']) for p in packets]
        prefixes.append(sequence)
        order = ''.join(d for d, _ in sequence)
        row = dict(label, directions=order, packets_in_window=len(order), client_packets=order.count('C'),
                   changes=sum(a != b for a, b in zip(order, order[1:])), verdict=decision['verdict'],
                   ack_52_without_syn_fin_rst=sum(
                       p['ip_bytes'] == 52 and p['tcp_flags'] == dict(syn=False, ack=True, fin=False, rst=False)
                       for p in packets))
        sig = classify.profile(packets)
        if sig is not None:
            contribution = direction_contribution(sig, references)
            for name, value in contribution.items():
                terms[name].append(value)
            terms['directions_and_count'].append(sum(contribution.values()))
        sessions.append(row)
    return {'samples': len(samples), 'scored_samples': len(terms['directions_and_count']),
            'common_directions': ''.join(prefix([s['directions'] for s in sessions])),
            'common_direction_ip_bytes': prefix(prefixes),
            'first_eight_directions': dict(Counter(s['directions'][:8] for s in sessions)),
            'median_weighted_web_minus_tunnel': {k: round(median(v), 8) for k, v in terms.items() if v},
            'windows': sessions}


def analyze(report_path, controls_path, arm):
    refs, digest = published_references()
    report = read(report_path)
    controls = read(controls_path)
    if report['status'] != 'pass' or controls['status'] != 'ok' or not controls['cleanup_ok']:
        raise ValueError('incomplete input report')
    groups = defaultdict(list)
    for session in report['sessions']:
        if session['arm'] != arm:
            continue
        capture_path = report_path.parent / session['capture']
        if sha(capture_path) != session['capture_sha256'] or not session['cleanup_ok']:
            raise ValueError('unexpected capture digest or project cleanup')
        phases = read(capture_path)
        if set(phases) != {'cold', 'warm'}:
            raise ValueError('expected two phase windows per Rogue tunnel')
        for phase, capture in phases.items():
            groups['rogue', phase].append(({'load': session['load'], 'pair': session['pair']}, capture))
    for case in controls['aligned']['cases']:
        groups[case['group'], case['phase']].append(({'load': case['load']}, case['capture']))
    expected = {(g, p) for g in ('rogue', 'xray', 'https1', 'https2') for p in ('cold', 'warm')}
    if set(groups) != expected:
        raise ValueError('expected Rogue, Xray and two web controls in both phases')
    result = {f'{g}/{p}': summarize(samples, refs, digest) for (g, p), samples in sorted(groups.items())}
    return {
        'schema': 'rogue-early-direction-analysis-v1', 'arm': arm, 'window_limit': classify.WINDOW,
        'legend': 'C = client to server; S = server to client. Sizes are outer IPv4 bytes at the capture point.',
        'scope': 'Outer TCP flags and IP sizes only. A 52-byte ACK flag does not establish zero TCP payload. '
                 'Direction terms are signed contributions to D(web) minus D(tunnel) at original weights. '
                 'The full direction string is descriptive and is not a classifier input.',
        'classifier_sha256': sha(Path(classify.__file__)), 'references_sha256': digest,
        'rogue_report_sha256': sha(report_path), 'controls_sha256': sha(controls_path),
        'all_cold_common_directions': ''.join(prefix([r['common_directions'] for k, r in result.items()
                                                       if k.endswith('/cold')])),
        'groups': result,
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rogue', type=Path, default=ARCHIVE / 'rogue-ab' / 'report.json')
    parser.add_argument('--controls', type=Path, default=ARCHIVE / 'xray-web.json.gz')
    parser.add_argument('--arm', choices=['before', 'after'], default='after')
    parser.add_argument('--output', type=Path, required=True, help='new report path')
    args = parser.parse_args()
    result = analyze(args.rogue, args.controls, args.arm)
    with args.output.open('x') as out:
        json.dump(result, out, indent=2, allow_nan=False)
        out.write('\n')
