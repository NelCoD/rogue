"""Replay passive lab captures with project-held-out VPN and ordinary web references."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from aligned import analyze
from packet_dataset import analyze as packet_dataset
from traffic_detection.classify import Reference, inspect_capture, profile, MAX_DISTANCE, MARGIN_RATIO, WINDOW
from traffic_detection.runtime import encode_references, published_references, verify_calibration
from traffic_detection import prefixes

DEFAULT_DATA = LAB.parent / 'research' / 'aligned-dataset-20261115'
TUNNELS = {'rogue', 'awg', 'xray'}
ALERTS = {'protocol_match', 'possible_tunnel'}
VERDICTS = ('protocol_match', 'possible_tunnel', 'web_like', 'inconclusive')


def read(path):
    if path.suffix == '.gz':
        with gzip.open(path, 'rt', encoding='utf-8') as stream:
            return json.load(stream)
    return json.loads(path.read_text())


def dataset(root):
    root = root.resolve()
    rows = analyze.load_xray([root/'xray-1.json', root/'xray-2.json'])
    for manifest in sorted(root.glob('tunnels*/manifest.json')):
        rows.extend(analyze.load_manifest(manifest, 'tunnels'))
    rows.extend(analyze.load_manifest(root/'http3-checkpoint'/'manifest.json', 'http3'))
    expected = {(g, phase, load, rep): 1 for g in analyze.GROUPS for phase in ('cold', 'warm')
                for load in analyze.LOADS for rep in (1, 2)}
    if Counter((r['group'], r['phase'], r['load'], r['repetition']) for r in rows) != expected:
        raise ValueError('incomplete or duplicated aligned corpus')
    train_projects = {r['project'] for r in rows if r['repetition'] == 1}
    test_projects = {r['project'] for r in rows if r['repetition'] == 2}
    if train_projects & test_projects:
        raise ValueError('project occurs in both calibration and evaluation')
    # The validated row supplies the capture location and evaluation label.
    # Neither the label nor any path is an input to the classifier.
    captures = {}
    for source in {r['source'] for r in rows}:
        report = read(Path(source))
        captures[source] = {(c['group'], c['phase'], c['load']): c['capture']
                            for c in report.get('aligned', report)['cases']}
    return [(row, captures[row['source']][row['group'], row['phase'], row['load']]) for row in rows]


def calibrate(cases):
    references = []
    for row, capture in cases:
        if row['repetition'] != 1:
            continue
        if capture.get('quality') != 'no_known_capture_loss' or capture.get('phase_check') != 'valid':
            continue
        if len(capture['flows']) != 1:
            raise ValueError('reference must describe one flow')
        signature = profile(capture['packets'])
        if signature is not None:
            references.append(Reference(capture['flows'][0]['transport'],
                                        'tunnel' if row['group'] in TUNNELS else 'web', signature))
    return references


def evaluate(cases, references):
    results = []
    by_group = {}
    counts = dict(tunnels=0, controls=0, true_alerts=0, false_alerts=0, abstained_tunnels=0, abstained_controls=0)
    for row, capture in cases:
        if row['repetition'] != 2:
            continue
        decisions = inspect_capture(capture, references)
        if len(decisions) != 1:
            raise ValueError('expected one flow per evaluation case')
        decision = decisions[0]
        verdict = decision['verdict']
        group = row['group']
        key = group + '/' + row['phase']
        by_group.setdefault(key, dict.fromkeys(VERDICTS, 0))[verdict] += 1
        population = 'tunnels' if group in TUNNELS else 'controls'
        counts[population] += 1
        if verdict in ALERTS:
            counts['true_alerts' if group in TUNNELS else 'false_alerts'] += 1
        if verdict == 'inconclusive':
            counts['abstained_' + population] += 1
        results.append({**{k: row[k] for k in ('group', 'phase', 'load', 'project')}, **decision})
    return {'schema': 'rogue-passive-evaluation-v1', 'calibration_repeat': 1, 'evaluation_repeat': 2,
            'window_packets': WINDOW, 'max_distance': MAX_DISTANCE, 'margin_ratio': MARGIN_RATIO,
            'references': len(references), 'held_out': len(results), 'counts': counts,
            'by_group': by_group, 'results': results}


def evaluate_udp_controls(manifest, references, calibration_projects):
    rows = packet_dataset.load_manifest(manifest, 'control')
    expected = {(g, load): 2 for g in ('udp', 'quic') for load in analyze.LOADS}
    if Counter((r['group'], r['load']) for r in rows) != expected:
        raise ValueError('incomplete UDP controls')
    by_group = {}
    results = []
    for source in sorted({r['source'] for r in rows}):
        detail = read(Path(source))
        if detail['project'] in calibration_projects:
            raise ValueError('UDP control project overlaps calibration')
        for case in detail['cases']:
            decisions = inspect_capture(case['capture'], references)
            if len(decisions) != 1:
                raise ValueError('expected one flow per UDP control')
            decision = decisions[0]
            group = case['application_protocol']
            by_group.setdefault(group, dict.fromkeys(VERDICTS, 0))[decision['verdict']] += 1
            results.append({'group': group, 'project': detail['project'], 'load': case['load'], **decision})
    return {'controls': len(results), 'false_alerts': sum(r['verdict'] in ALERTS for r in results),
            'by_group': by_group, 'results': results}


def find_captures(node, path='$'):
    """Keep both full and sliced captures, with distinct paths and independent evidence."""
    if isinstance(node, dict):
        if node.get('schema') in ('rogue-packet-observation-v1', 'rogue-aligned-packet-v1'):
            yield path, node
        else:
            for name, value in node.items():
                yield from find_captures(value, path + '.' + name)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from find_captures(value, f'{path}[{index}]')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    series = commands.add_parser('prefixes', help='compare cold TCP patterns across client A/B and SOCKS projects')
    series.add_argument('root', type=Path)
    series.add_argument('--output', type=Path)
    for name in ('evaluate', 'inspect'):
        cmd = commands.add_parser(name)
        cmd.add_argument('--output', type=Path, help='write JSON to a new file')
        if name == 'inspect':
            cmd.add_argument('capture', type=Path, help='capture or lab report containing captures')
        else:
            cmd.add_argument('--dataset', type=Path, default=DEFAULT_DATA)
            cmd.add_argument('--udp-controls', type=Path, help='independent packet-dataset controls manifest')
            cmd.add_argument('--export-references', type=Path, help='write fitted calibration to a new file')
    args = parser.parse_args(argv)
    if args.command == 'prefixes':
        _, reference_digest = published_references()
        report = {'schema': 'rogue-prefix-replay-v1', **prefixes.cycle(args.root)}
    elif args.command == 'evaluate':
        cases = dataset(args.dataset)
        references = calibrate(cases)
        encoded = encode_references(references)
        reference_digest = hashlib.sha256(encoded).hexdigest()
        report = evaluate(cases, references)
        if args.dataset.resolve() == DEFAULT_DATA.resolve():
            # Keep the raw export and its hash honest, and verify that this
            # platform reproduces all decisions made with the frozen model.
            adjusted = verify_calibration(references)
            frozen, digest = published_references()
            if evaluate(cases, frozen) != report:
                raise ValueError('recalibration changed held-out results')
            report['published_check'] = {'sha256': digest, 'adjacent_timing_values': adjusted,
                                         'identical_held_out_results': True}
        if args.udp_controls:
            projects = {r['project'] for r, _ in cases if r['repetition'] == 1}
            report['additional_controls'] = evaluate_udp_controls(args.udp_controls, references, projects)
        if args.export_references:
            with args.export_references.open('xb') as stream:
                stream.write(encoded)
    else:
        references, reference_digest = published_references()
        captures = []
        for path, cap in find_captures(read(args.capture)):
            flows = inspect_capture(cap, references)
            if cap.get('schema') == 'rogue-aligned-packet-v1':
                patterns = prefixes.starts(cap)
                for flow in flows:
                    if flow['transport'] == 'tcp':
                        flow['cold_prefix_signed_ip_bytes'] = patterns[flow['flow_id']]
            captures.append({'path': path, 'quality': cap.get('quality'), 'flows': flows,
                             'status': 'observed' if flows else 'empty_capture'})
        if not captures:
            raise ValueError('no supported packet captures in input')
        report = {'schema': 'rogue-passive-inspection-v1', 'captures': captures}
    report['references_sha256'] = reference_digest
    report['classifier_sha256'] = hashlib.sha256(Path(__file__).with_name('classify.py').read_bytes()).hexdigest()
    if args.output:
        with args.output.open('x') as stream:
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write('\n')
        report = {k: v for k, v in report.items() if k not in ('results', 'captures')}
        if 'additional_controls' in report:
            report['additional_controls'] = {k: v for k, v in report['additional_controls'].items() if k != 'results'}
        report['output'] = str(args.output)
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, ValueError) as exc:
        sys.exit(str(exc))
