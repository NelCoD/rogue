#!/usr/bin/env python3
"""Paired, randomized local Rogue TCP_NODELAY experiment; no protocol ranking."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
sys.path.insert(0,str(LAB))
from triad_compare.analysis import verify_report
import workload_contract as contract


def schedule(seed,blocks):
    rng=random.Random(seed); plan=[]
    # Balance order, then shuffle it so time effects are not assigned to a mode.
    order=[('off','on'),('on','off')]*(blocks//2)
    if blocks%2: order.append(rng.choice([('off','on'),('on','off')]))
    rng.shuffle(order)
    for block,pair in enumerate(order,1):
        plan.extend({'block':block,'mode':mode,'seed':seed+block-1} for mode in pair)
    return plan


def summarize(entries,blocks,per_cell):
    result={}
    for mode in ('off','on'):
        runs=[r for r in entries if r['mode']==mode]
        verified=[r for r in runs if r.get('verified')]
        rows=[x for r in verified for x in r['rows']]
        observed=[x for r in runs for x in r.get('observed_sessions',[])]
        byload={}
        for load in contract.LOADS:
            part=[x for x in rows if x['load']==load and x['outcome']=='success']
            byload[load]={'successful_sessions':len(part),'independent_tunnels':len({x['tunnel'] for x in part}),
                'first_verified_median_ms':statistics.median(x['first_verified_ms'] for x in part) if part else None,
                'useful_down_bytes':sum(x['useful_down'] for x in part),
                'successful_duration_ms':sum(x['duration_ms'] for x in part)}
        result[mode]={'planned_runs':blocks,'started_runs':len(runs),'verified_runs':len(verified),
            'failed_or_unverified_runs':len(runs)-len(verified),'not_started_runs':blocks-len(runs),
            'planned_sessions':blocks*per_cell*len(contract.LOADS),
            'observed_sessions':len(observed),'observed_success':sum(x.get('outcome')=='success' for x in observed),
            'observed_error_or_blocked':sum(x.get('outcome') in ('error','blocked') for x in observed),
            'loads':byload}
    return result


def run(args):
    if not 1<=args.blocks<=20 or not 1<=args.per_cell<=20: raise ValueError('blocks and per-cell must be 1..20')
    if args.output_dir.exists() or not args.output_dir.parent.is_dir(): raise ValueError('output directory must be new with an existing parent')
    args.output_dir.mkdir(mode=0o700)
    plan=schedule(args.seed,args.blocks); manifest=args.output_dir/'manifest.json'
    report={'schema':1,'status':'incomplete','created_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'image':args.image,'prefix':args.prefix,'seed':args.seed,'blocks':args.blocks,'per_cell':args.per_cell,
        'plan':plan,'runs':[],'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'workload_spec_sha256':contract.SPEC_SHA256,
        'limitations':['local randomized paired tunnel runs, not a comparison with other transports',
           'pre-existing local image and host are trusted; background load is not controlled',
           'resource counters include measurement overhead; interface IP bytes are not wire bytes',
           'summary uses fully verified runs; failures and unstarted runs are separately counted']}
    def save():
        tmp=manifest.with_suffix('.tmp')
        with tmp.open('w') as f: json.dump(report,f,ensure_ascii=False,indent=2)
        os.replace(tmp,manifest)
    save(); signatures=set(); projects=set()
    try:
        for index,case in enumerate(plan,1):
            rawpath=args.output_dir/f'{index:02d}-block{case["block"]}-{case["mode"]}.json'
            command=[sys.executable,str(HERE/'run.py'),'--image',args.image,'--prefix',args.prefix,
                     '--suite','--seed',str(case['seed']),'--per-cell',str(args.per_cell),
                     '--tcp-nodelay',case['mode'],'--output',str(rawpath)]
            report['current']={**case,'raw_report':rawpath.name}; save()
            print(f'[{index}/{len(plan)}] block={case["block"]} TCP_NODELAY={case["mode"]}',flush=True)
            started=time.monotonic(); code=None; error=None
            try:
                proc=subprocess.run(command,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,timeout=600)
                code=proc.returncode
                if code: error=(proc.stderr or '').strip()[-1200:] or 'child returned nonzero'
            except subprocess.TimeoutExpired: error='timeout; child cleanup not confirmed'
            entry={**case,'raw_report':rawpath.name,'exit_code':code,'verified':False,'elapsed_seconds':round(time.monotonic()-started,3)}
            if error: entry['error']=error
            raw=None
            try:
                raw=json.loads(rawpath.read_text()); entry.update(raw_status=raw.get('status'),cleanup_ok=raw.get('cleanup_ok'),project=raw.get('project'))
                entry['raw_sha256']=hashlib.sha256(rawpath.read_bytes()).hexdigest()
                observed=raw.get('workload_sessions')
                if isinstance(observed,list):
                    entry['observed_sessions']=[{'load':x.get('load'),'outcome':x.get('outcome')} for x in observed if isinstance(x,dict)]
                if code!=0 or raw.get('tcp_nodelay_mode')!=case['mode'] or raw.get('seed')!=case['seed'] or raw.get('workload_per_load')!=args.per_cell: raise ValueError('run failed or settings mismatch')
                if raw.get('image_id')!=args.image or raw.get('transport_socket_readback')!={'client':int(case['mode']=='on'),'server':int(case['mode']=='on')}: raise ValueError('image or socket readback mismatch')
                if raw.get('project') in projects or not raw.get('project'): raise ValueError('project identity missing or reused')
                identity=json.dumps(raw.get('source_sha256'),sort_keys=True)
                if signatures and identity not in signatures: raise ValueError('source identity changed')
                rows=verify_report('rogue',raw)
                projects.add(raw['project']); signatures.add(identity)
                entry.update(verified=True,rows=rows,resources=raw.get('workload_resources'))
            except (OSError,ValueError,TypeError,KeyError) as exc: entry['verification_error']=str(exc)
            report['runs'].append(entry); report.pop('current',None)
            report['summary']=summarize(report['runs'],args.blocks,args.per_cell); save()
            print(f'    status={entry.get("raw_status","missing")} verified={entry["verified"]} cleanup={entry.get("cleanup_ok","unknown")}',flush=True)
            if raw is None or raw.get('cleanup_ok') is not True:
                report['stopped_reason']='cleanup not confirmed; remaining runs not started'; break
        report['status']='complete' if len(report['runs'])==len(plan) and all(r['verified'] for r in report['runs']) else 'partial'
    except KeyboardInterrupt:
        report['status']='interrupted'; report['stopped_reason']='interrupted; inspect current child and cleanup'
    finally:
        report['finished_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
        report['summary']=summarize(report['runs'],args.blocks,args.per_cell); save()
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True); parser.add_argument('--prefix',default='10.251')
    parser.add_argument('--output-dir',type=Path,required=True); parser.add_argument('--seed',type=int,default=20261114)
    parser.add_argument('--blocks',type=int,default=6); parser.add_argument('--per-cell',type=int,default=2)
    try:
        result=run(parser.parse_args()); print(json.dumps({'status':result['status'],'summary':result['summary']},ensure_ascii=False,indent=2))
        sys.exit(0 if result['status']=='complete' else 1)
    except (OSError,ValueError,RuntimeError) as exc:
        print('nodelay_ab: '+str(exc),file=sys.stderr); sys.exit(1)
