"""Replay paired, isolated UDP experiments with the frozen observer and a sensitivity check."""
import argparse
from collections import Counter
from datetime import datetime, timedelta
import json
from pathlib import Path
from statistics import median
import subprocess
import sys

from duplex import detail
from report_store import read_report
from run import ROOT, validate
from resume_overlay import VERSION as RESUME
from traffic_detection.endpoints import _paired, _tcp_shape, unpack

ARCHIVE = ROOT/'research/observer-20261207'
# Profile, seed, timed duplex seconds, and which arm runs first. The one-minute
# activity capture has its own clock, separate from the 2 s smoke measurement.
PLAN = {'clean-1':('clean',71201,15,'after'), 'varied':('clean',71202,15,'before'),
        'delay':('delay',71203,20,'after'), 'loss':('loss',71204,25,'before'),
        'clean-2':('clean',71205,15,'before'), 'activity':('clean',71206,2,'after')}
CASES = tuple(PLAN)
# Follow-ups to a single outlying upload sample. Keep the original plan intact.
PLAN.update({'delay-2':('delay',71207,20,'before'), 'delay-3':('delay',71208,20,'after')})


def measure(folder, names, experiment, gateway):
    if len(set(names)) != len(names):
        raise ValueError('repeated workload')
    folder.mkdir(parents=True,exist_ok=False)
    for name in names:
        profile, seed, seconds, first = PLAN[name]
        arms = ['before','after'] if first=='before' else ['after','before']
        for arm in arms:
            command = [sys.executable, str(Path(__file__).with_name('run.py')), '--only','rogue_split',
                       '--gateway',gateway,'--network',profile,'--seed',str(seed),'--seconds',str(seconds),
                       '--output',str(folder/f'{name}-{arm}.json')]
            command += ['--activity'] if name=='activity' else ['--observe','--duplex']
            if name=='varied':
                command += ['--udp-probes','varied']
            if arm=='after':
                command.append('--lab-udp-'+experiment)
            print('Measuring',name,arm,flush=True)
            subprocess.run(command,check=True)


def similar_run(packets):
    """Count adjacent short exchanges allowing different lengths on every turn."""
    values = []
    for p in packets:
        flags = p['tcp_flags']
        if flags['fin'] or flags['rst']:
            break
        if not flags['syn'] and p['ip_bytes'] > 60:
            values.append(p['ip_bytes'] if p['direction']=='client_to_server' else -p['ip_bytes'])
    longest = length = 0
    previous = -3
    for i, (a,b) in enumerate(zip(values,values[1:])):
        if 80 <= a <= 512 and b < 0 and abs(a+b) <= 24:
            length = length + 1 if previous == i-2 else 1
            longest = max(length, longest)
            previous = i
    return longest


def linked_exchanges(shapes, *, require_setup):
    """Ignore opening sizes, optionally dropping the early setup-turn test too."""
    return any(a['large_ip_bytes'] >= 16384 and (not require_setup or a['setup_turns'] >= 5)
               and a['start'] < b['start'] <= a['end'] + 100_000_000
               and not b['large_ip_bytes'] and b['similar_pairs'] >= 5
               for a in shapes.values() for b in shapes.values())


def features(obs):
    cap = unpack(obs)
    shapes = {}
    for flow in cap['flows']:
        fid = flow['flow_id']
        packets = [p for p in cap['packets'] if p['flow_id']==fid]
        shape = _tcp_shape(packets)
        if shape is None:
            continue
        shapes[fid] = dict(shape, similar_pairs=similar_run(packets),
                           ip_bytes=sum(p['ip_bytes'] for p in packets))
    # Diagnostic only. Keep the trained model and the recorded endpoint verdict intact.
    relaxed = {fid:dict(s,consecutive_pairs=s['similar_pairs']) for fid,s in shapes.items()}
    return dict(strict_pair=bool(_paired(shapes)), relaxed_pair=bool(_paired(relaxed)),
                behavior_only=linked_exchanges(shapes, require_setup=True),
                bulk_and_echo=linked_exchanges(shapes, require_setup=False), flows=shapes)


def controls():
    counts = Counter()
    for folder in (ARCHIVE, ARCHIVE/'confirm'):
        for mtu in (1280,1420,1500):
            report = read_report(folder/f'https-{mtu}.json')
            validate(report)
            block, = report['projects']
            for obs in block['https'].values():
                evidence = features(obs)
                counts.update(total=1, strict=int(evidence['strict_pair']), relaxed=int(evidence['relaxed_pair']),
                              behavior_only=int(evidence['behavior_only']), bulk_and_echo=int(evidence['bulk_and_echo']))
    return dict(counts)


def pair(before, after):
    version = after.get('lab_udp',{}).get('version')
    extra = {'lab/tun_compare/udp_overlay.py', 'lab/tun_compare/resume_overlay.py' if version == RESUME
             else 'lab/tun_compare/udp_shape/codec.go'}
    fields = ('docker','images','seed','seconds','duplex','only','group','http2','flow_read',
              'go','network_profile','shape_before','observe','activity','udp_probes','endpoint_rules')
    if (any(before.get(k)!=after.get(k) for k in fields) or before.get('lab_udp') or not after.get('lab_udp')
            or before['only']!='rogue_split' or not before['observe']
            or before['go_gateway']['binary'] != after['lab_udp']['base_binary']
            or before['binary_sha256']==after['binary_sha256']
            or before['go_gateway']['mode']!=after['go_gateway']['mode']
            or set(after['sources'])-set(before['sources']) != extra
            or any(after['sources'].get(k)!=v for k,v in before['sources'].items())):
        raise ValueError('incompatible paired inputs')
    result = dict(experiment=version, seed=before['seed'], profile=before['network_profile'], seconds=before['seconds'],
                  probes=before.get('udp_probes','activity' if before['activity'] else 'fixed'))
    for arm, report in [('before',before),('after',after)]:
        if report['status'] != 'pass':
            raise ValueError('incomplete measurement')
        validate(report)
        block, = report['projects']
        signal = block['endpoint_detection']['observation']
        info = features(block['observation'])
        last = block['observation']['flows'][-1]
        if last['phase'] != 'udp':
            raise ValueError('missing separate UDP channel')
        lane = info['flows'].get(last['flow'])
        row = dict(project=block['project'], verdict=signal['verdict'], **info,
                   udp_outer_bytes=lane['ip_bytes'] if lane else None)
        if report['duplex']:
            speed, = detail(report, allow_single=True)
            row['performance'] = {k:speed[k] for k in ('download','upload','p95_ms','udp_sent','udp_missed',
                                                       'cpu_ms_per_mib','loss_pct','zeros')}
        result[arm] = row
    if before['duplex']:
        result['change_pct'] = {key:100*(result['after']['performance'][key] /
                                         result['before']['performance'][key]-1)
                                for key in ('download','upload','cpu_ms_per_mib')}
    if result['before']['project']==result['after']['project']:
        raise ValueError('project reused across variants')
    return result


def compare(folder, names=CASES):
    rows, builds, projects, periods = {}, {}, set(), []
    if not names or len(set(names))!=len(names):
        raise ValueError('expected distinct comparison cases')
    for name in names:
        reports = [read_report(folder/f'{name}-{arm}.json') for arm in ('before','after')]
        row = pair(*reports)
        for arm, report in zip(('before','after'),reports):
            ident = row[arm]['project']
            build = [report['binary_sha256'],report['go_gateway']['binary']]
            if ident in projects or builds.setdefault(arm, build) != build:
                raise ValueError('duplicate project or changed build')
            projects.add(ident)
            start = datetime.fromisoformat(report['projects'][0]['sessions'][0]['utc'])
            periods.append((start, start+timedelta(seconds=row['seconds'])))
        expected = 'activity' if name=='activity' else 'varied' if name=='varied' else 'fixed'
        profile,seed,seconds,_ = PLAN[name]
        if (row['profile']!=profile or row['probes']!=expected or row['seed']!=seed or row['seconds']!=seconds or
                reports[0]['duplex']!=(name!='activity')):
            raise ValueError('wrong observation workload or network')
        rows[name] = row
    periods.sort()
    if any(end > start for (_,end),(start,_) in zip(periods,periods[1:])):
        raise ValueError('overlapping measurements')
    clean = [r for r in rows.values() if r['profile']=='clean' and 'change_pct' in r]
    changes = {k:median(r['change_pct'][k] for r in clean) for k in ('download','upload')} if clean else {}
    counts = {arm:dict(high=sum(r[arm]['verdict']=='high_tunnel_evidence' for r in rows.values()),
                       bulk_and_echo=sum(r[arm]['bulk_and_echo'] for r in rows.values()),
                       behavior_only=sum(r[arm]['behavior_only'] for r in rows.values()),
                       relaxed=sum(r[arm]['relaxed_pair'] for r in rows.values())) for arm in ('before','after')}
    return dict(schema='rogue-udp-shape-ab-v1',builds=builds,counts=counts,controls=controls(),
                median_clean_paired_change_pct=changes,pairs=rows)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('--cases',nargs='+',choices=tuple(PLAN),default=CASES)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--run',choices=('pad','resume'),help='collect fresh measurements in a new folder')
    parser.add_argument('--gateway',help='existing local Go lab image, only for --run')
    args = parser.parse_args()
    if bool(args.run) != bool(args.gateway):
        parser.error('supply --run and --gateway together')
    if args.run:
        measure(args.folder,args.cases,args.run,args.gateway)
    result = compare(args.folder,args.cases)
    if args.output:
        with args.output.open('x',encoding='utf-8') as target:
            json.dump(result,target,indent=2,allow_nan=False)
            target.write('\n')
        result.pop('pairs')
    print(json.dumps(result,indent=2,allow_nan=False))
