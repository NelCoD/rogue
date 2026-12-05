#!/usr/bin/env python3
"""Check an A/B manifest against raw reports and calculate paired summaries."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import nodelay_ab
from triad_compare.analysis import verify_report
import workload_contract as contract


def analyze(path):
    path=path.resolve(); report=json.loads(path.read_text()); entries=report['runs']; blocks=report['blocks']
    if report['plan']!=nodelay_ab.schedule(report['seed'],blocks): raise ValueError('plan mismatch')
    if report['summary']!=nodelay_ab.summarize(entries,blocks,report['per_cell']): raise ValueError('summary mismatch')
    if len(entries)>len(report['plan']): raise ValueError('extra run')
    projects=set(); identities=set()
    for expected,entry in zip(report['plan'],entries):
        if any(entry.get(k)!=v for k,v in expected.items()): raise ValueError('run does not match plan')
        if 'raw_sha256' not in entry:
            if entry.get('verified'): raise ValueError('verified run lacks raw report')
            continue
        rawpath=(path.parent/entry['raw_report']).resolve()
        if rawpath.parent!=path.parent or rawpath.name!=entry['raw_report']: raise ValueError('invalid raw path')
        data=rawpath.read_bytes()
        if hashlib.sha256(data).hexdigest()!=entry['raw_sha256']: raise ValueError('raw hash mismatch')
        raw=json.loads(data)
        observed=raw.get('workload_sessions')
        if isinstance(observed,list):
            expected_observed=[{'load':x.get('load'),'outcome':x.get('outcome')} for x in observed if isinstance(x,dict)]
            if entry.get('observed_sessions')!=expected_observed: raise ValueError('observed sessions mismatch')
        if entry.get('verified'):
            if entry.get('exit_code')!=0 or raw.get('status')!='pass' or raw.get('cleanup_ok') is not True: raise ValueError('invalid verified run')
            if raw.get('image_id')!=report['image'] or raw.get('tcp_nodelay_mode')!=entry['mode'] or raw.get('seed')!=entry['seed'] or raw.get('workload_per_load')!=report['per_cell']: raise ValueError('settings mismatch')
            if raw.get('transport_socket_readback')!={'client':int(entry['mode']=='on'),'server':int(entry['mode']=='on')}: raise ValueError('socket readback mismatch')
            if not raw.get('project') or raw['project'] in projects: raise ValueError('duplicate or missing project')
            projects.add(raw['project']); identities.add(json.dumps(raw.get('source_sha256'),sort_keys=True))
            if verify_report('rogue',raw)!=entry.get('rows') or raw.get('workload_resources')!=entry.get('resources'): raise ValueError('raw run differs from manifest')
    if len(identities)>1: raise ValueError('source changed between runs')
    paired=[]
    for block in range(1,blocks+1):
        pair={entry['mode']:entry for entry in entries if entry['block']==block and entry.get('verified')}
        if set(pair)!={'on','off'}: continue
        loads={}
        for load in contract.LOADS:
            medians={mode:statistics.median(row['first_verified_ms'] for row in run['rows'] if row['load']==load and row['outcome']=='success') for mode,run in pair.items()}
            loads[load]={'off_ms':medians['off'],'on_ms':medians['on'],'on_minus_off_ms':medians['on']-medians['off']}
        resources={}
        for mode,entry in pair.items():
            delta=(entry.get('resources') or {}).get('delta',{})
            client=delta.get('client'); server=delta.get('server')
            useful=sum(row['useful_down'] for row in entry['rows'] if row['outcome']=='success')
            resources[mode]={'peer_cpu_seconds':(client['cpu_usage_usec']+server['cpu_usage_usec'])/1000000 if client and server else None,
                'client_underlay_ip_bytes':client['rx_bytes']+client['tx_bytes'] if client else None,'verified_useful_down_bytes':useful}
        paired.append({'block':block,'loads':loads,'resources':resources})
    return {'schema':1,'status':'complete' if report['status']=='complete' else 'partial',
       'manifest_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
       'analyzer_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
       'runs_recorded':len(entries),'paired_verified_blocks':len(paired),'pairs':paired,
       'median_paired_change_ms':{load:statistics.median(p['loads'][load]['on_minus_off_ms'] for p in paired) if paired else None for load in contract.LOADS},
       'limitations':['medians are calculated per independent tunnel, then paired by block',
         'resource counters include measurement processes and other traffic during non-identical snapshot intervals',
         'only verified pairs enter paired timing estimates; see manifest for failures and incomplete runs']}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--manifest',required=True,type=Path); p.add_argument('--output',required=True,type=Path)
    try:
        args=p.parse_args(); result=analyze(args.manifest)
        with args.output.open('x') as f: json.dump(result,f,ensure_ascii=False,indent=2); f.write('\n')
        print(json.dumps({'status':result['status'],'paired_verified_blocks':result['paired_verified_blocks'],'median_paired_change_ms':result['median_paired_change_ms']}))
    except (OSError,ValueError,TypeError,KeyError,StopIteration) as exc:
        print('analyze_nodelay: '+str(exc),file=sys.stderr); sys.exit(1)
