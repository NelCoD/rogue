"""Compare matched Rogue runs, including server CPU and stalls under loss."""
import argparse
from datetime import datetime, timedelta
import json
from pathlib import Path

from report_store import read_report, source_key
from audit import summarize
from compare import COMMON
from run import GROUPS

REQUIRED = (*COMMON, 'server/compose.yaml', 'client/core/protocol.go', 'client/core/split.go',
            'client/core/bench/tun_bench_linux_test.go', 'lab/vps_server/desktop_fixture.py')


def engine(report):
    native = report.get('go_gateway')
    return 'go-'+native['mode'] if native else 'python'


def compare_engines(reports):
    if not reports:
        raise ValueError('no measurements')
    ref = reports[0]
    required = tuple(source_key(ref['sources'], path) for path in REQUIRED)
    seen = set()
    periods = []
    rows = []
    cells = set()
    build = None
    for report in reports:
        if (report['group']!='ab' or report['observe'] or report['only'] or report.get('duplex')
                or bool(report.get('shape_before'))!=bool(ref.get('shape_before'))
                or any(report[k]!=ref[k] for k in ('docker','seconds','binary_sha256','go'))
                or any(report['sources'][k]!=ref['sources'][k] for k in required)
                or report['images']['pki']!=ref['images']['pki']):
            raise ValueError('different client, workload or runtime')
        native = report.get('go_gateway')
        if native:
            pair = (native['binary'],report['images']['gateway'])
            if build and pair!=build:
                raise ValueError('different native builds')
            build = pair
        for row,project in zip(summarize(report),report['projects'],strict=True):
            role = row['transport']
            key = (engine(report),role,row['profile'],report['seed'])
            if (role not in GROUPS['ab'] or project['project'] in seen or key in cells):
                raise ValueError('duplicate or unexpected measurement')
            cells.add(key)
            seen.add(project['project'])
            session, = project['sessions']
            start = datetime.fromisoformat(session['utc'])
            periods.append((start,start+timedelta(seconds=report['seconds'])))
            m = session['metrics']
            stats = project.get('relay_stats')
            rows.append(dict(engine=engine(report),transport=role,profile=row['profile'],seed=report['seed'],
                        mbps=row['tcp_mbps'],max_gap_ms=row['tcp_gap_ms'],zero_seconds=row['zero_seconds'],
                        udp_missed=row['udp_missed_1s'],p95_ms=row['udp_p95_with_deadline_ms'],
                        server_ms_mib=m['peer_cpu_us']['exit']/1000/(m['verified_bytes']/2**20),
                        cpu_ms_mib=m['cpu_ms_mib'],relay=stats))
    periods.sort()
    if any(a[1]>b[0] for a,b in zip(periods,periods[1:])):
        raise ValueError('overlapping tests')
    return sorted(rows,key=lambda r:(r['profile'],r['seed'],r['transport'],r['engine']))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reports',type=Path,nargs='+')
    parser.add_argument('--json',action='store_true')
    args = parser.parse_args()
    rows = compare_engines([read_report(p) for p in args.reports])
    if args.json:
        print(json.dumps(rows,indent=2,allow_nan=False))
    else:
        print('network seed     transport    engine       Mb/s    gap ms  zero s  missed  server ms/MiB   retrans  drops main/udp')
        for r in rows:
            extra = ''
            if s:=r['relay']:
                extra = f" {s['main_retrans']:9}  {s['dropped_batches']}"
            print(f"{r['profile']:7} {r['seed']} {r['transport']:12} {r['engine']:10} {r['mbps']:7.2f} "
                  f"{r['max_gap_ms']:9.2f} {r['zero_seconds']:6} {r['udp_missed']:7} {r['server_ms_mib']:14.2f}"+extra)
