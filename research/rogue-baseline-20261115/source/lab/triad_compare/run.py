#!/usr/bin/env python3
"""Run independent local Xray, AWG and Rogue tunnel baselines, without ranking."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent; LAB=HERE.parent
sys.path.insert(0,str(LAB)); sys.path.insert(0,str(HERE))
from awg_lab.run import local_docker,ensure_image,ensure_subnets
import workload_contract as contract
import analysis


def schedule(seed,repeats):
    rng=random.Random(seed); plan=[]
    for block in range(1,repeats+1):
        variants=list(analysis.KINDS); rng.shuffle(variants)
        plan.extend({'kind':kind,'block':block,'seed':seed+block-1} for kind in variants)
    return plan


def signature(kind,report):
    fields={'xray':('lab_image_id','xray_image_id','app_sha256','runner_sha256','xray_version'),
            'awg':('lab_image_id','awg_image_id','backend','awg_profile','source_sha256'),
            'rogue':('image_id','source_sha256','nat_backend')}[kind]
    result={field:report.get(field) for field in fields}
    if any(value is None for value in result.values()): raise ValueError('missing software identity')
    return result


def observed_sessions(kind,report):
    """Record partial outcomes even when a whole participant run is rejected.

    These are unvalidated raw observations, not verified successes or evidence
    of reliability; an absent or malformed outcome remains unknown.
    """
    field='sessions' if kind=='xray' else 'workload_sessions'
    rows=report.get(field)
    if not isinstance(rows,list): return []
    if kind=='xray': rows=[row for row in rows if isinstance(row,dict) and row.get('group')=='xray']
    return [{'load':row.get('load'),'outcome':row.get('outcome') if row.get('outcome') in ('success','error','blocked') else 'unknown'}
            for row in rows if isinstance(row,dict)]


def observed_summary(entries,repeats,per_cell):
    result={}
    for kind in analysis.KINDS:
        runs=[entry for entry in entries if entry['kind']==kind]
        rows=[row for entry in runs for row in entry.get('observed_sessions',[])]
        result[kind]={'planned_sessions':repeats*per_cell*len(contract.LOADS),'observed_raw_sessions':len(rows),
                      'raw_success':sum(row['outcome']=='success' for row in rows),
                      'raw_error':sum(row['outcome']=='error' for row in rows),
                      'raw_blocked':sum(row['outcome']=='blocked' for row in rows),
                      'raw_unknown':sum(row['outcome']=='unknown' for row in rows),
                      'meaning':'unvalidated raw outcomes, including rejected or partial runs; missing sessions are not successes'}
    return result


def child_command(case,args,output):
    common=['--prefix',args.prefix,'--seed',str(case['seed']),'--per-cell',str(getattr(args,'per_cell',1)),'--output',str(output)]
    if case['kind']=='xray':
        return [sys.executable,str(LAB/'xray_compare'/'run.py'),'--lab-image',args.lab_image,'--xray-image',args.xray_image,*common]
    if case['kind']=='awg':
        return [sys.executable,str(LAB/'awg_lab'/'run.py'),'--awg-image',args.awg_image,'--lab-image',args.lab_image,
                '--profile','baseline','--awg-profile',args.awg_profile,'--backend','uapi','--suite','--udp-probe',*common]
    return [sys.executable,str(LAB/'nat_poc'/'run.py'),'--image',args.lab_image,'--suite',*common]


def run(args):
    if not 1<=args.repeats<=10: raise ValueError('repeats must be 1..10')
    per_cell=getattr(args,'per_cell',1)
    if not 1<=per_cell<=20: raise ValueError('per-cell must be 1..20')
    if args.output_dir.exists() or not args.output_dir.parent.is_dir(): raise ValueError('output-dir must be a new directory in an existing parent')
    local_docker()
    for img in (args.lab_image,args.awg_image,args.xray_image): ensure_image(img)
    ensure_subnets(args.prefix)
    output=args.output_dir.absolute(); output.mkdir(mode=0o700,exist_ok=False)
    manifest=output/'manifest.json'; plan=schedule(args.seed,args.repeats)
    report={'schema':1,'status':'incomplete','created_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'seed':args.seed,'repeats':args.repeats,'per_load_per_tunnel':per_cell,'prefix':args.prefix,'awg_profile':args.awg_profile,
        'workload_spec':contract.SPEC,'workload_spec_sha256':contract.SPEC_SHA256,'plan':plan,'runs':[],
        'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'analyzer_sha256':hashlib.sha256((HERE/'analysis.py').read_bytes()).hexdigest(),
        'images':{'lab':args.lab_image,'awg':args.awg_image,'xray':args.xray_image},
        'measurement_modes':analysis.MODES,'tunnel_state_mismatch':True,'strict_cross_participant_comparison':'rejected',
        'warnings':['descriptive only: Xray opens a new TLS transport per application session; Rogue and AWG use warm shared tunnels',
          'separate isolated Docker projects, paths, ports, authentication, workloads adapters and service timing differ',
          'three randomized blocks do not measure network censorship, internet, Windows or representative performance',
          'successful run summaries exclude failed/incomplete runs; inspect all planned, failed and missing runs',
          'UDP app paths are not equivalent: Xray and AWG adapters do not provide app UDP; AWG peer-only probe is separate',
          'existing HTTPS control is HTTP/1.1 only; AWG UDP observer is not applicable to TCP TLS',
          'resource state, CPU and other local containers are not controlled or measured']}
    def save():
        tmp=output/('.manifest-'+str(os.getpid())+'.tmp')
        try:
            fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
            with os.fdopen(fd,'w') as f: json.dump(report,f,ensure_ascii=False,indent=2)
            os.replace(tmp,manifest)
        finally: tmp.unlink(missing_ok=True)
    save(); signatures={}; projects=set(); unsafe=False
    try:
        fixture=LAB/'nat_poc'/'test_workload.py'
        report['rogue_workload_fixture_sha256']=hashlib.sha256(fixture.read_bytes()).hexdigest()
        test=subprocess.run([sys.executable,'-m','unittest','discover','-s',str(LAB/'nat_poc'),'-p','test_workload.py'],
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=30)
        report['rogue_workload_fixture_passed']=test.returncode==0; save()
        if test.returncode:
            report['status']='partial'; report['stopped_reason']='Rogue independent HTTP fixture failed'; return report
        for index,case in enumerate(plan,1):
            path=output/f'{index:02d}-{case["kind"]}-block{case["block"]}.json'
            print(f'[{index}/{len(plan)}] {case["kind"]} block {case["block"]}',flush=True)
            report['current']={**case,'raw_report':path.name}; save()
            command=child_command(case,args,path); started=time.monotonic(); exit_code=None; error=None
            try:
                proc=subprocess.run(command,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,timeout=600)
                exit_code=proc.returncode
                if exit_code: error=(proc.stderr or '').strip()[-1200:] or 'participant returned nonzero'
            except subprocess.TimeoutExpired:
                error='participant timed out; cleanup may be incomplete'
            entry={**case,'raw_report':path.name,'duration_seconds':round(time.monotonic()-started,3),
                   'exit_code':exit_code,'verified':False,'raw_status':'missing'}
            if error: entry['error']=error
            raw=None
            if path.exists():
                try:
                    raw=json.loads(path.read_text()); entry['raw_status']=raw.get('status','unknown')
                    entry['cleanup_ok']=raw.get('cleanup_ok'); entry['project']=raw.get('project')
                    entry['observed_sessions']=observed_sessions(case['kind'],raw)
                    entry['udp']=analysis.udp_result(case['kind'],raw)
                    if exit_code!=0: raise ValueError('participant command failed')
                    if case['kind']=='xray' and (raw.get('lab_image_id')!=args.lab_image or raw.get('xray_image_id')!=args.xray_image): raise ValueError('Xray images mismatch')
                    if case['kind']=='awg' and (raw.get('lab_image_id')!=args.lab_image or raw.get('awg_image_id')!=args.awg_image or raw.get('awg_profile')!=args.awg_profile): raise ValueError('AWG images or profile mismatch')
                    if case['kind']=='rogue' and raw.get('image_id')!=args.lab_image: raise ValueError('Rogue image mismatch')
                    if case['kind']=='awg' and raw.get('peer_udp_probe',{}).get('status')!='pass': raise ValueError('peer UDP probe incomplete')
                    if (raw.get('per_cell') if case['kind']=='xray' else raw.get('workload_per_load'))!=per_cell: raise ValueError('workload count mismatch')
                    rows=analysis.verify_report(case['kind'],raw); sign=signature(case['kind'],raw)
                    if case['kind'] in signatures and signatures[case['kind']]!=sign: raise ValueError('software identity differs across runs')
                    project=raw.get('project')
                    if not isinstance(project,str) or project in projects: raise ValueError('missing or repeated project identity')
                    projects.add(project); signatures[case['kind']]=sign
                    entry.update(verified=True,validated_rows=rows,software_identity=sign)
                except (OSError,ValueError,TypeError,KeyError) as exc:
                    entry['verification_error']=str(exc)
            else:
                entry['udp']=analysis.udp_result(case['kind'],None)
            report['runs'].append(entry); report.pop('current',None)
            report['summary']=analysis.summarize(report['runs'],args.repeats,per_cell)
            report['observed_outcomes']=observed_summary(report['runs'],args.repeats,per_cell); save()
            print(f'    status={entry["raw_status"]} verified={entry["verified"]} cleanup={entry.get("cleanup_ok","unknown")}',flush=True)
            if raw is None or raw.get('cleanup_ok') is not True:
                report['stopped_reason']='cleanup missing or unconfirmed; remaining runs were not started'; unsafe=True; break
        report['status']='descriptive_only' if not unsafe and len(report['runs'])==len(plan) and all(x['verified'] for x in report['runs']) else 'partial'
    except (OSError,subprocess.TimeoutExpired) as exc:
        report['status']='partial'; report['stopped_reason']='preflight or orchestration failure: '+type(exc).__name__
    except KeyboardInterrupt:
        report['status']='interrupted'; report['stopped_reason']='interrupted; current raw report may require cleanup review'
    finally:
        report['finished_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
        report['summary']=analysis.summarize(report['runs'],args.repeats,per_cell)
        report['observed_outcomes']=observed_summary(report['runs'],args.repeats,per_cell); save()
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lab-image',required=True); p.add_argument('--xray-image',required=True); p.add_argument('--awg-image',required=True)
    p.add_argument('--prefix',default='10.249'); p.add_argument('--seed',type=int,default=20261114)
    p.add_argument('--repeats',type=int,default=3); p.add_argument('--per-cell',type=int,default=1,help='TCP sessions per load in each project, 1..20')
    p.add_argument('--awg-profile',choices=('default','junk3'),default='junk3')
    p.add_argument('--output-dir',type=Path,required=True)
    try:
        result=run(p.parse_args()); print(json.dumps({'status':result['status'],'manifest':'manifest.json','runs':len(result['runs'])},ensure_ascii=False))
        sys.exit(0 if result['status']=='descriptive_only' else 1)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('triad_compare: '+str(exc),file=sys.stderr); sys.exit(1)
