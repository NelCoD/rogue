"""Compare starts to a held-out single-channel session on the same link."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from report_store import read_report
from run import validate
from traffic_detection.prefixes import compare


def analyze(reports):
    # The earlier SOCKS/TUN archives used different segmentation offloads.
    # Compare only like-for-like observations in this run, excluding the
    # reference connection itself from the pattern-match denominators.
    training = []
    reference_project = None
    groups = defaultdict(list)
    decisions = defaultdict(Counter)
    paired = defaultdict(Counter)
    projects = set()
    for report in reports:
        if (report['status'] != 'pass' or not report['observe'] or report['network_profile'] != 'clean'
                or any(report[k] != reports[0][k] for k in ('sources','images','binary_sha256','docker'))):
            raise ValueError('missing capture or mixed builds')
        validate(report)
        for block in report['projects']:
            if block['project'] in projects:
                raise ValueError('duplicate capture project')
            projects.add(block['project'])
            flows = block['observation']['flows']
            stats = paired[block['transport']]
            stats['projects'] += 1
            if len(flows) == 2 and [f['phase'] for f in flows] == ['tcp', 'udp']:
                stats['two_phases'] += 1
                first, second = (f['prefix'] for f in flows)
                if first and second:
                    stats['both_complete'] += 1
                    stats['same_first_three'] += int(first[:3] == second[:3])
                    stats['same_four'] += int(first == second)
            for f in flows:
                label = block['transport'] + '/' + f['phase']
                decisions[label][f['verdict']] += 1
                if block['transport'] == 'rogue' and not training and f['prefix']:
                    training.append(tuple(f['prefix']))
                    reference_project = block['project']
                elif block['transport'] != 'awg':
                    groups[label].append(tuple(f['prefix']) if f['prefix'] is not None else None)
    evidence = compare(training, groups)
    return {'reference_project': reference_project, 'projects': len(projects),
            'verdicts': dict(decisions), 'paired_starts': dict(paired), 'prefixes': evidence}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reports', type=Path, nargs='+')
    args = parser.parse_args()
    print(json.dumps(analyze([read_report(f) for f in args.reports]), indent=2))
