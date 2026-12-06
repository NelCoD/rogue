"""Audit and join disjoint TUN benchmark groups from one measurement cycle."""
import argparse
from datetime import datetime, timedelta
import json
from pathlib import Path

from report_store import read_report
from audit import summarize
from run import GROUPS, PROFILES

# These files define the common network and byte-counting contract. The Go
# benchmark binary and gateway may change between a competitor and Rogue run.
COMMON = ('lab/tun_compare/link.py', 'lab/tun_compare/segmentation.py',
          'lab/tun_compare/workload.py', 'lab/packet_dataset/offload_control.py',
          'lab/packet_capture.py', 'lab/xray_compare/profiles.py', 'lab/xray_tun_poc/run.py')


def compare(reports):
    if not reports:
        raise ValueError('no reports')
    reference = reports[0]
    seen = set()
    periods = []
    table = {}
    for report in reports:
        if (report['schema'] != 'rogue-tun-comparison-v2' or report['observe'] or report.get('duplex')
                or report['network_profile'] is not None or report['group'] not in ('full', 'ab', 'peers')
                or any(report[k] != reference[k] for k in ('docker', 'seconds', 'seed'))
                or bool(report.get('shape_before')) != bool(reference.get('shape_before'))
                or any(report['sources'][k] != reference['sources'][k] for k in COMMON)
                or any(report['images'][k] != reference['images'][k] for k in ('pki', 'awg', 'xray'))):
            raise ValueError('incompatible workload, environment or plan')
        for row, project in zip(summarize(report), report['projects'], strict=True):
            name = row['transport']
            profile = row['profile']
            if project['project'] in seen or (name, profile) in table:
                raise ValueError('reused project or duplicate measurement')
            seen.add(project['project'])
            start = datetime.fromisoformat(project['sessions'][0]['utc'])
            periods.append((start, start + timedelta(seconds=report['seconds'])))
            table[name, profile] = row
    periods.sort()
    if any(now[0] < previous[1] for previous, now in zip(periods, periods[1:])):
        raise ValueError('overlapping load tests')
    if set(table) != {(name, p) for name in GROUPS['full'] for p in PROFILES}:
        raise ValueError('missing comparison cells')
    return {name: {profile: table[name, profile] for profile in PROFILES} for name in GROUPS['full']}


def loss_pair(baseline, repeat):
    if (baseline['group'] not in ('ab', 'full') or repeat['group'] != 'ab'
            or repeat['network_profile'] != 'loss' or baseline['network_profile'] is not None
            or baseline['observe'] or repeat['observe'] or baseline['seed'] == repeat['seed']
            or baseline.get('go_gateway') != repeat.get('go_gateway')
            or baseline.get('http2')!=repeat.get('http2')
            or baseline.get('duplex')!=repeat.get('duplex')
            or baseline.get('shape_before')!=repeat.get('shape_before')
            or any(baseline[k] != repeat[k] for k in ('images', 'docker', 'seconds', 'binary_sha256', 'sources'))):
        raise ValueError('expected a new seed with identical Rogue builds and duration')
    pairs = []
    ids = set()
    for report in (baseline, repeat):
        if any(project['project'] in ids for project in report['projects']):
            raise ValueError('project reused in repeat')
        ids.update(project['project'] for project in report['projects'])
        pair = [r for r in summarize(report) if r['profile']=='loss' and r['transport'] in GROUPS['ab']]
        pairs.append(pair)
    if [r['transport'] for r in pairs[0]] != [r['transport'] for r in reversed(pairs[1])]:
        raise ValueError('expected a counterbalanced repeat')
    return pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reports', nargs='+', type=Path)
    parser.add_argument('--repeat', type=Path)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    reports = [read_report(f) for f in args.reports]
    table = compare(reports)
    results = {'matrix': table}
    if args.repeat:
        base = next(r for r in reports if r['group'] in ('ab', 'full'))
        results['loss_pairs'] = loss_pair(base, read_report(args.repeat))
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2, allow_nan=False))
        return
    print('Transport       clean Mb/s   delay Mb/s   loss Mb/s   UDP on time (loss)   p95 ms')
    for name, row in table.items():
        loss = row['loss']
        tail = loss['udp_p95_with_deadline_ms']
        p95 = '>1000' if tail is None else f'{tail:.2f}'
        speeds = ' '.join(f"{row[p]['tcp_mbps']:11.2f}" for p in PROFILES)
        print(f"{name:15} {speeds}     {loss['udp_sent']-loss['udp_missed_1s']:4}/{loss['udp_sent']:<4}       {p95:>8}")
    for pair in results.get('loss_pairs', []):
        for row in pair:
            print(row['transport'], round(row['tcp_mbps'], 3), 'Mb/s, missed',
                  row['udp_missed_1s'], 'of', row['udp_sent'], 'queue_full', row['queue_full'])


if __name__ == '__main__':
    main()
