"""Audit the one-way 40 ms control with each transport and both setup orders."""
import argparse
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from statistics import median

from report_store import read_bytes, read_report
from audit import direction
from run import HZ, validate

MODES = {None: 'tls', 'ip': 'h2-ip', 'streams': 'h2-streams'}


def socket_info(report, path):
    project, = report['projects']
    start = datetime.fromisoformat(project['sessions'][0]['utc'])
    samples = [json.loads(line) for line in read_bytes(path).decode('utf-8').splitlines()]
    if len(samples)!=3 or len({s.get('server') for s in samples})!=1:
        raise ValueError('missing socket snapshots or changed server')
    mains = []
    times = []
    for sample in samples:
        if sample['project']!=project['project'] or sample.get('error'):
            raise ValueError('wrong project or missing snapshot')
        times.append(datetime.fromisoformat(sample['utc']))
        lines = sample['ss'].splitlines()
        if len(lines)!=4 or any('10.246.3.2:4433' not in s for s in lines[::2]):
            raise ValueError('expected both established TCP sockets')
        # Identify the bulk channel by bytes on the wire, never by socket order.
        pair = []
        for endpoint, info in zip(lines[::2],lines[1::2]):
            counters = dict(re.findall(r'\b(\w+):([0-9.]+)',info))
            pair.append((int(counters['bytes_sent']),endpoint.split()[-1],counters))
        mains.append(max(pair,key=lambda s:s[0]))
    if (len({s[1] for s in mains})!=1 or times[0]<start or times[-1]>=start+timedelta(seconds=report['seconds'])
            or any(a>=b for a,b in zip(times,times[1:])) or any(a[0]>=b[0] for a,b in zip(mains,mains[1:]))):
        raise ValueError('bulk socket changed, not growing or sampled outside the test')
    return {name:median(float(s[2][name]) for s in mains) for name in ('minrtt','rtt','cwnd','mss','snd_wnd')}


def compare(reports, tls_repeat=False):
    if not reports:
        raise ValueError('no controls')
    reference = reports[0]
    rows = {}
    projects = set()
    windows = []
    for r in reports:
        if (r['status'] != 'pass' or r['group'] != 'ab' or r['only'] not in ('rogue', 'rogue_split')
                or r['network_profile'] != 'delay' or r['seconds'] != 60 or r['observe'] or r['duplex']
                or type(r['shape_before']) is not bool or r['http2'] not in MODES
                or not r.get('go_gateway')
                or any(r[k] != reference[k] for k in ('go', 'docker', 'images', 'binary_sha256', 'seed',
                                                       'sources', 'go_gateway', 'only'))):
            raise ValueError('expected matching 60 s one-way controls')
        validate(r)
        project, = r['projects']
        session, = project['sessions']
        m = session['metrics']
        key = (MODES[r['http2']], r['shape_before'])
        if key in rows or project['project'] in projects:
            raise ValueError('duplicate control or project')
        projects.add(project['project'])
        for side in ('down', 'up'):
            direction(session, side)
        start = datetime.fromisoformat(session['utc'])
        if start.utcoffset() is None or m['max_send_lag_ms'] >= 1000 / HZ:
            raise ValueError('missing time zone or stalled sender')
        windows.append((start, start + timedelta(seconds=r['seconds'])))
        samples = session['app']['tcp_bytes_by_second']
        rows[key] = dict(name=key[0], before=key[1], mbps=m['tcp_mbps'], rtt_ms=m['outer_rtt_ms'],
                         first_10=sum(samples[:10])*8/1e7, last_10=sum(samples[-10:])*8/1e7,
                         gap_ms=m['max_tcp_gap_ms'], missed=m['udp_missed_1s'],
                         retrans=project['relay_stats']['main_retrans'], cpu_ms_mib=m['cpu_ms_mib'])
    windows.sort()
    if any(a[1] > b[0] for a,b in zip(windows, windows[1:])):
        raise ValueError('control windows overlap')
    order = [('tls',True),('tls',False)] if tls_repeat else [
        (mode, before) for mode in MODES.values() for before in (False, True)]
    if set(rows) != set(order):
        raise ValueError('incomplete or unexpected set of transport and setup controls')
    if tls_repeat and (not reports[0]['shape_before'] or
            reports[0]['projects'][0]['sessions'][0]['utc'] >= reports[1]['projects'][0]['sessions'][0]['utc']):
        raise ValueError('expected a reverse-order TLS pair')
    return [rows[key] for key in order]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reports', type=Path, nargs='+')
    parser.add_argument('--sockets', action='store_true', help='audit the adjacent .sockets files')
    parser.add_argument('--repeat-tls', action='store_true')
    args = parser.parse_args()
    reports = [read_report(f) for f in args.reports]
    data = compare(reports, args.repeat_tls)
    print('mode        netem    Mb/s    first10  last10   RTT ms  gap ms  missed   retrans  CPU ms/MiB')
    for r in data:
        print(f"{r['name']:11} {'before' if r['before'] else 'after':6} {r['mbps']:8.2f} "
              f"{r['first_10']:8.2f} {r['last_10']:7.2f} {r['rtt_ms']:7.2f} {r['gap_ms']:7.1f} "
              f"{r['missed']:7} {r['retrans']:9} {r['cpu_ms_mib']:11.2f}")
    if args.sockets:
        for report,file in zip(reports,args.reports):
            print(file.stem, socket_info(report,file.with_suffix('.sockets')))
