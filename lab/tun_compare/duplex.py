"""Validate and join the sustained full-duplex series. No Docker needed."""
import argparse
from datetime import datetime,timedelta
import json
from pathlib import Path
from statistics import median

from report_store import read_report
from audit import summarize
from compare import COMMON
from run import GROUPS,PROFILES

DURATIONS = {'clean':60,'delay':300,'loss':60}


def minutes(values):
    return [sum(values[i:i+60])*8/1e6/len(values[i:i+60]) for i in range(0,len(values),60)]


def detail(report, *, allow_single=False):
    rows = []
    for p,stats in zip(report['projects'],summarize(report,allow_single=allow_single),strict=True):
        row, = p['sessions']
        app,m = row['app'],row['metrics']
        up = app['upload']['bytes_by_second']
        down = app['tcp_bytes_by_second']
        tcp = [s['upload'] for s in app['tcp_samples']]
        if any(not (0<=s['rtt_us'] and s['snd_mss']>0 and s['snd_cwnd']>0 and s['retrans']>=0) for s in tcp):
            raise ValueError('invalid socket evidence')
        if any(a['retrans']>b['retrans'] for a,b in zip(tcp,tcp[1:])):
            raise ValueError('TCP retransmission counter decreased')
        rows.append(dict(transport=p['transport'],profile=row['profile'],seconds=app['seconds'],
            download=m['tcp_mbps'],upload=m['upload_mbps'],download_minutes=minutes(down),upload_minutes=minutes(up),
            zeros=[down.count(0),up.count(0)],download_gap_ms=m['max_tcp_gap_ms'],
            upload_block_gap_ms=m['upload_block_gap_ms'],p95_ms=stats['udp_p95_with_deadline_ms'],
            udp_sent=stats['udp_sent'],udp_missed=stats['udp_missed_1s'],outer_rtt_ms=m['outer_rtt_ms'],
            upload_socket_median_rtt_ms=median(s['rtt_us'] for s in tcp)/1000,
            sampled_upload_retrans=tcp[-1]['retrans'],cpu_ms_per_mib=sum(m['peer_cpu_us'].values())/1000/
              ((sum(up)+sum(down))/2**20),loss_pct=[stats['down']['pct'],stats['up']['pct']]))
    return rows


def matrix(reports, sustained_loss=False, *, split_only=False):
    if not reports:
        raise ValueError('no reports')
    ref=reports[0]
    builds=None
    periods=[]
    seen=set()
    table={name:{} for name in GROUPS['full'] if not split_only or name!='rogue'}
    durations = dict(DURATIONS,loss=300) if sustained_loss else DURATIONS
    for report in reports:
        network=report['network_profile']
        if (report.get('duplex') is not True or report['group'] not in ('peers','ab','full')
                or report['observe'] or network not in durations or report['seconds']!=durations[network]
                or (network!='clean' and report.get('shape_before') is not True)
                or any(report[k]!=ref[k] for k in ('seed','docker'))
                or any(report['sources'][k]!=ref['sources'][k] for k in COMMON)
                or any(report['images'][k]!=ref['images'][k] for k in ('pki','xray','awg'))):
            raise ValueError('incompatible workload, runtime or duration')
        if report['group']!='peers':
            if report.get('http2')!=('flows' if sustained_loss else 'streams') or not report.get('go_gateway'):
                raise ValueError('expected the Go stream experiment')
            if sustained_loss and report.get('flow_read') not in (16384,32768,65536):
                raise ValueError('expected bounded upload reads')
            build=(report['images']['gateway'],report['go_gateway'],report['binary_sha256'],
                   report.get('http2'),report.get('flow_read'))
            if builds is not None and builds!=build:
                raise ValueError('mixed Rogue implementations')
            builds=build
        if split_only and report['only'] != (None if report['group']=='peers' else 'rogue_split'):
            raise ValueError('expected only the dedicated UDP configuration')
        for p,r in zip(report['projects'],detail(report,allow_single=split_only),strict=True):
            name=r['transport']
            if p['project'] in seen or network in table[name]:
                raise ValueError('duplicate project or result')
            seen.add(p['project'])
            t=datetime.fromisoformat(p['sessions'][0]['utc'])
            periods.append((t,t+timedelta(seconds=report['seconds'])))
            table[name][network]=r
    periods.sort()
    if any(a[1]>b[0] for a,b in zip(periods,periods[1:])):
        raise ValueError('load windows overlap')
    if any(set(row)!=set(PROFILES) for row in table.values()):
        raise ValueError('missing configuration or profile')
    return table


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('reports',type=Path,nargs='+')
    p.add_argument('--json',action='store_true')
    p.add_argument('--partial',action='store_true',help='inspect individual runs without claiming a full matrix')
    p.add_argument('--sustained-loss',action='store_true',help='require the flows experiment and 300 seconds on both impaired profiles')
    args=p.parse_args()
    reports=[read_report(f) for f in args.reports]
    if args.partial:
        if not all(r.get('duplex') for r in reports):
            raise ValueError('expected duplex workloads')
        rows=[d for r in reports for d in detail(r,allow_single=True)]
    else:
        table=matrix(reports,args.sustained_loss)
        rows=[series[k] for series in table.values() for k in PROFILES]
    if args.json:
        print(json.dumps(rows,indent=2,allow_nan=False))
        return
    print('variant          profile    down     up   UDP on time     p95 ms     gaps ms (down/up)   zero seconds')
    for r in rows:
        tail='>1000' if r['p95_ms'] is None else f"{r['p95_ms']:.2f}"
        print(f"{r['transport']:16} {r['profile']:6} {r['download']:8.2f} {r['upload']:7.2f} "
              f"{r['udp_sent']-r['udp_missed']:5}/{r['udp_sent']:<4} {tail:>9} "
              f"{r['download_gap_ms']:10.1f} {r['upload_block_gap_ms']:8.1f}    {r['zeros']}")


if __name__=='__main__':
    main()
