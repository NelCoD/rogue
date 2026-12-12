"""Replay sustained runs, loss controls and observations for the two-connection experiment."""
import argparse
import base64
from collections import Counter
from datetime import datetime, timedelta
import gzip
import json
from pathlib import Path

from report_store import read_report, source_key
from audit import direction
from duplex import matrix
from run import validate
from visibility import series, evidence

MATRIX=('peers-clean','peers-delay','peers-loss','rogue-clean','final-delay','rogue-loss')
CONTROLS=('control-streams','control-large','control-small')
ACTIVITY=('activity-streams','activity-flows')


def same_build(r, reference):
    if (r['status']!='pass' or not r.get('go_gateway') or
            any(r[k]!=reference[k] for k in ('binary_sha256','go_gateway','images','docker','go')) or
            any(r['sources'].get(k)!=v for k,v in reference['sources'].items())):
        raise ValueError('Rogue client, gateway, runner or common source changed')
    validate(r)


def unique_projects(reports):
    ids=set()
    periods=[]
    for report in reports:
        for p in report['projects']:
            if p['project'] in ids:
                raise ValueError('project reused')
            ids.add(p['project'])
            row,=p['sessions']
            start=datetime.fromisoformat(row['utc'])
            if start.utcoffset() is None:
                raise ValueError('missing timezone')
            periods.append((start,start+timedelta(seconds=report['seconds'])))
    periods.sort()
    if any(a[1]>b[0] for a,b in zip(periods,periods[1:])):
        raise ValueError('simultaneous loads')


def controls(reports,reference):
    expected=[('streams',None),('flows',0),('flows',16384)]
    if [(r['http2'],r['flow_read']) for r in reports]!=expected:
        raise ValueError('expected the reference, isolated sockets, then bounded reads')
    unique_projects(reports)
    result=[]
    for r in reports:
        same_build(r,reference)
        if (r['only']!='rogue_split' or r['group']!='ab' or r['network_profile']!='loss'
                or r['seconds']!=60 or r['seed']!=reference['seed'] or r['observe']
                or not r['duplex'] or not r['shape_before']):
            raise ValueError('expected comparable one-minute split-UDP loss tests')
        p,=r['projects']
        session,=p['sessions']
        for side in ('down','up'):
            direction(session,side)
        m=session['metrics']
        if m['max_send_lag_ms']>=100 or m['udp_sent']!=600:
            raise ValueError('incomplete probe schedule')
        app=session['app']
        result.append(dict(mode=r['http2'],cap=r['flow_read'],down=m['tcp_mbps'],up=m['upload_mbps'],
            gaps=[m['max_tcp_gap_ms'],m['upload_block_gap_ms']],missed=m['udp_missed_1s'],
            empty=[app['tcp_bytes_by_second'].count(0),app['upload']['bytes_by_second'].count(0)]))
    return result


def warm_blocks(obs,sliding=False):
    """After validate(), replay every full 32-packet block within one phase and socket."""
    from traffic_detection.classify import behavioral_evidence, WINDOW
    from traffic_detection.runtime import published_references
    refs=published_references()[0]
    raw=json.loads(gzip.decompress(base64.b64decode(obs['metadata_gzip_base64'],validate=True)))
    start=obs['app']['start_ns']-raw['capture_origin_ns']
    width=20*10**9
    result={}
    for i,phase in enumerate(obs['windows']):
        by_kind={}
        for f,item in zip(obs['flows'],phase['flows'],strict=True):
            packets=[p for p in raw['packets'] if p['flow_id']==f['flow']
                     and start+i*width<=p['capture_elapsed_ns']<start+(i+1)*width]
            if len(packets)!=item['packets'] or item['kind']!=f['phase']:
                raise ValueError('inconsistent activity window')
            decisions=[behavioral_evidence('tcp',packets[j:j+WINDOW],refs)
                       for j in range(0,len(packets)-WINDOW+1,WINDOW)]
            if not decisions or decisions[0]['verdict']!=item['verdict']:
                raise ValueError('first block mismatch')
            by_kind[f['phase']]=dict(verdicts=dict(Counter(d['verdict'] for d in decisions)),
                reasons=dict(Counter(d['reason'] for d in decisions)),tail=len(packets)%WINDOW)
            if sliding:
                # Shift one packet at a time. These observations heavily overlap.
                counts=Counter()
                alarms=[]
                for j in range(len(packets)-WINDOW+1):
                    decision=(decisions[j//WINDOW] if j%WINDOW==0 else
                              behavioral_evidence('tcp',packets[j:j+WINDOW],refs))
                    counts[decision['verdict']]+=1
                    if decision['verdict']=='possible_tunnel':
                        alarms.append(j)
                by_kind[f['phase']]['sliding']=dict(verdicts=dict(counts),alarm_starts=alarms)
        result[phase['label']]=by_kind
    return result


def activity(reports,reference,sliding=False):
    if [(r.get('http2'),r.get('flow_read')) for r in reports]!=[('streams',None),('flows',16384)]:
        raise ValueError('wrong activity modes')
    unique_projects(reports)
    out=[]
    for r in reports:
        same_build(r,reference)
        if (not r.get('activity') or r.get('only') or r['seed']!=reference['seed']
                or r['sources']!=reports[0]['sources']):
            raise ValueError('mixed observation workloads')
        for p in r['projects']:
            o=p['observation']
            out.append(dict(mode=r['http2'],variant=p['transport'],
                blocks=warm_blocks(o,sliding),
                cold={f['phase']:f['verdict'] for f in o['flows']},
                prefixes={f['phase']:f['prefix'] for f in o['flows']},
                warm={w['label']:{f['kind']:f['verdict'] for f in w['flows']} for w in o['windows']}))
    return out


def windows_result(report,reference):
    guest=report['guest']
    test=guest['test']
    sources = reference['sources']
    shared = [source_key(sources, 'client/core/flow.go')]
    # The first archived client kept its entire TCP path in flow.go.
    tcp = source_key(sources, 'client/core/flow_tcp.go')
    if tcp in sources:
        shared.extend([tcp, source_key(sources, 'client/core/netstack.go')])
        if report.get('targets') != [1, 1]:
            raise ValueError('each Wintun target must confirm one connection')
    if (report['status']!='pass' or not report['cleanup'] or not report['paired']
            or report['server']!=reference['go_gateway']['binary']
            or any(not reference['sources'].get(k) or report['sources'].get(k)!=reference['sources'][k] for k in shared)
            or report['binary']!=guest['sha256'].lower() or not guest['secure_boot']
            or test['code']!=0 or '--- PASS: TestFlowWintunQA' not in test['output']
            or 'flow read cap 16384 bytes' not in test['output']
            or 'verified 2 concurrent TCP sockets, 524288 bytes each direction, 5 UDP echoes' not in test['output']
            or (report['tcp'],report['udp'])!=(2,5)):
        raise ValueError('incomplete or incompatible Wintun test')
    return dict(build=guest['build'],tcp=report['tcp'],udp=report['udp'],secure_boot=guest['secure_boot'])


def audit(folder,windows=None,sliding=False):
    def load(names):
        return [read_report(folder/(n+'.json')) for n in names]
    inputs=load(MATRIX)
    reference=inputs[-1]
    table=matrix(inputs,sustained_loss=True)
    tests=load(CONTROLS)
    extended=load(ACTIVITY)
    short=series(folder)
    if {(r['https_mtu'],r['seed']) for r in short}!={(m,reference['seed']+i)
            for i in range(3) for m in (1280,1500)}:
        raise ValueError('missing or unmatched cold sessions')
    for r in [*inputs[3:],*short]:
        same_build(r,reference)
        if r['http2']!='flows' or r.get('flow_read')!=16384:
            raise ValueError('wrong final mode')
    if not all(r.get('matched_https') for r in short):
        raise ValueError('missing HTTPS controls')
    unique_projects([*inputs,*tests,*extended,*short])
    result=dict(matrix=table,controls=controls(tests,reference),activity=activity(extended,reference,sliding),
                short=evidence(short))
    if windows is not None:
        result['windows']=windows_result(read_report(windows),reference)
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('--windows',type=Path,help='also check a disposable Wintun QA report')
    parser.add_argument('--sliding',action='store_true',help='check sensitivity to all starting offsets')
    parser.add_argument('--json',action='store_true')
    args=parser.parse_args()
    data=audit(args.folder,args.windows,args.sliding)
    if args.json:
        print(json.dumps(data,indent=2,allow_nan=False))
    else:
        rows=[r for variants in data['matrix'].values() for r in variants.values()]
        print('Checked',len(rows),'runs,',sum(r['seconds'] for r in rows),'seconds,',
              sum(r['udp_sent'] for r in rows),'UDP requests')
        for sample in data['controls']:
            print('control',sample)
        for a in data['activity']:
            windows=Counter(v for phase in a['warm'].values() for v in phase.values())
            counts=Counter()
            shifted=Counter()
            for phase in a['blocks'].values():
                for block in phase.values():
                    counts.update(block['verdicts'])
                    if args.sliding:
                        shifted.update(block['sliding']['verdicts'])
            print(a['mode'],a['variant'],a['cold'],'warm',dict(windows),'all full blocks',dict(counts))
            if args.sliding:
                print('overlapping windows',dict(shifted))
        for m,stats in data['short'].items():
            print(m,'primary',stats['main']['verdicts'],'udp',stats['udp']['verdicts'])
        if 'windows' in data:
            print('Wintun',data['windows'])
