#!/usr/bin/env python3
"""Run local Rogue, Xray and AWG observer scenarios, without ranking."""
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

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
sys.path.insert(0,str(LAB))
from awg_lab.run import local_docker, ensure_image, ensure_subnets
from xray_compare.run import sni_case_valid
from dpi_udp_awg.run import check_counters
from dpi_tcp_poc.run import assess_candidate, verify_control_events
import workload_contract

KINDS=('rogue','xray','awg')
XRAY_ISOLATION={'control_allowed','app_cannot_directly_reach_dpi','app_cannot_directly_reach_xray_server',
                'app_cannot_directly_reach_control','canary_positive_echo','canary_positive_logged',
                'canary_xray_request_sent','canary_no_xray_connection','canary_no_negative_nonce','canary_no_xray_echo'}


def schedule(seed,repeats):
    rng=random.Random(seed); result=[]
    for block in range(1,repeats+1):
        kinds=list(KINDS); rng.shuffle(kinds)
        result.extend({'block':block,'kind':kind,'seed':seed+block-1} for kind in kinds)
    return result


def child_command(case,args,output):
    common=['--prefix',args.prefix,'--seed',str(case['seed'])]
    if case['kind']=='rogue':
        return [sys.executable,str(LAB/'dpi_tcp_poc'/'run.py'),'--image',args.lab_image,
                '--repeats','1','--output-dir',str(output),*common]
    if case['kind']=='awg':
        return [sys.executable,str(LAB/'dpi_udp_awg'/'run.py'),'--lab-image',args.lab_image,
                '--awg-image',args.awg_image,'--awg-profile',args.awg_profile,'--repeats','1',
                '--output-dir',str(output),*common]
    return [sys.executable,str(LAB/'xray_compare'/'run.py'),'--lab-image',args.lab_image,
            '--xray-image',args.xray_image,'--per-cell','1','--sni-experiment',
            '--output',str(output),*common]


def rogue_case_valid(manifest, entry, detail):
    mode = entry['mode']
    control_outcome = 'error' if mode == 'block' else 'success'
    controls = [(row.get('sni'), row.get('outcome')) for row in detail.get('controls', [])]
    if (controls != [('control.local', 'success'), ('rogue-server', control_outcome)]
            or detail.get('direct_underlay_bypass') != 'unreachable'
            or detail.get('app_direct_resource_bypass') != 'unreachable'
            or detail.get('resource_direct_positive') is not True
            or detail.get('https_control', {}).get('outcome') != 'success'):
        return False

    events = detail.get('observer_events', [])
    application = detail.get('workload', {})
    if 'status_meaning' in manifest or 'candidate' in entry or 'candidate' in detail:
        prefix = manifest.get('prefix')
        if not isinstance(prefix, str) or detail.get('candidate_activity_closed') is not True:
            return False
        accepts = detail.get('observer_accepts', [])
        if not verify_control_events(events, prefix + '.2.4', mode, accepts):
            return False
        measured = assess_candidate(events, prefix + '.2.2', application, detail.get('client_events', []), accepts)
        return (measured['measurement_complete'] and measured == detail.get('candidate') == entry.get('candidate')
                and (application.get('outcome') != 'success'
                     or application.get('useful_down') == len(workload_contract.BODIES['/short'])))

    # The original fixed-reference series recorded four ordered events without
    # accept identities or a separately classified candidate.
    action = 'blocked' if mode == 'block' else 'pass'
    expected = [('control.local', 'pass', 'known'), ('rogue-server', action, 'known'),
                ('web.local', 'pass', 'known'), ('rogue-server', action, 'known')]
    observed = [(e.get('sni'), e.get('action'), e.get('observation')) for e in events if isinstance(e, dict)]
    return len(events) == 4 and observed == expected and application.get('outcome') == control_outcome


def assess(kind,raw,report_path,images):
    """Reject missing or failed evidence; never infer a zero from missing data."""
    if kind=='xray':
        clean=raw.get('cleanup_ok') is True
        cases=(raw.get('sni_experiment') or {}).get('cases',[])
        pairs={(x.get('mode'),x.get('group')) for x in cases if isinstance(x,dict)}
        expected={(m,g) for m in ('nonmatch','block') for g in ('xray','https')}
        good=(raw.get('status')=='ok' and clean and raw.get('lab_image_id')==images['lab']
              and raw.get('xray_image_id')==images['xray'] and len(cases)==4 and pairs==expected
              and raw.get('runner_sha256')==hashlib.sha256((LAB/'xray_compare'/'run.py').read_bytes()).hexdigest()
              and raw.get('app_sha256')==hashlib.sha256((LAB/'lab.py').read_bytes()).hexdigest()
              and all(x.get('passed') is True and x.get('observer_match_count')==len(x.get('observer_events',[]))
                      and sni_case_valid(x,x.get('application',{}),x.get('observer_events')) for x in cases)
              and isinstance(raw.get('isolation_checks'),dict) and set(raw['isolation_checks'])==XRAY_ISOLATION
              and all(value is True for value in raw['isolation_checks'].values())
              and raw.get('probes_complete') is True)
        return good,clean,{'sni_cases':len(cases),'xray_attempts':[x.get('observer_match_count') for x in cases if x.get('group')=='xray']}
    cases=raw.get('cases',[])
    # A previous case's cleanup says nothing about a currently running case.
    # An incomplete child may have left its latest project or secrets behind.
    clean=(raw.get('status') in ('pass','partial') and raw.get('current') is None
           and bool(cases) and all(isinstance(x,dict) and x.get('cleanup_ok') is True for x in cases))
    good=(raw.get('status')=='pass' and len(cases)==2 and clean)
    expected={'rogue':{'nonmatch','block'},'awg':{'pass','drop'}}[kind]
    good=good and {x.get('mode') for x in cases if isinstance(x,dict)}==expected
    if kind=='rogue': good=good and raw.get('image_id')==images['lab']
    else: good=good and raw.get('images')=={'lab':images['lab'],'awg':images['awg']}
    sources=raw.get('source_sha256')
    if not isinstance(sources,dict) or not sources: good=False
    else:
        for name,digest in sources.items():
            source=(LAB/name).resolve()
            if not source.is_relative_to(LAB.resolve()) or not source.is_file() or hashlib.sha256(source.read_bytes()).hexdigest()!=digest:
                good=False
    rows=[]
    for entry in cases:
        if not isinstance(entry,dict) or entry.get('status')!='pass':
            good=False; continue
        path=report_path.parent/entry.get('report','')
        if not path.is_file() or not path.resolve().is_relative_to(report_path.parent.resolve()):
            good=False; continue
        try: detail=json.loads(path.read_text())
        except (OSError,ValueError): good=False; continue
        if detail.get('status')!='pass' or detail.get('cleanup_ok') is not True or detail.get('mode')!=entry.get('mode'):
            good=False
        if kind=='rogue':
            good=good and rogue_case_valid(raw,entry,detail)
        else:
            outcome='error' if entry['mode']=='drop' else 'success'
            sessions=detail.get('sessions',[])
            good=good and detail.get('app_direct_bypass')=='unreachable' and detail.get('resource_direct_positive') is True
            good=good and len(sessions)==2 and all(x.get('outcome')==outcome for x in sessions)
            good=good and check_counters(entry['mode'],detail.get('observer',{}))
            if len(sessions)==2:
                good=good and sessions[0].get('measurement_mode')=='first_app_session_no_prewarm'
                good=good and sessions[1].get('measurement_mode')==('warm_tunnel_tcp_session' if outcome=='success' else 'app_session_after_failed_tunnel')
        rows.append({'mode':entry.get('mode'),'report':entry.get('report'),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    return good,clean,{'cases':rows}


def run(args):
    if args.output_dir.exists() or not args.output_dir.parent.is_dir(): raise ValueError('output-dir must be a new directory')
    if not 1<=args.repeats<=5: raise ValueError('repeats must be 1..5')
    local_docker()
    images={'lab':args.lab_image,'xray':args.xray_image,'awg':args.awg_image}
    for image in images.values(): ensure_image(image)
    ensure_subnets(args.prefix)
    out=args.output_dir.absolute(); out.mkdir(mode=0o700)
    source=[HERE/'run.py', LAB/'dpi_tcp_poc'/'run.py', LAB/'dpi_tcp_poc'/'observer.py',
            LAB/'dpi_udp_awg'/'run.py', LAB/'dpi_udp_awg'/'observer.py',
            LAB/'xray_compare'/'run.py', LAB/'lab.py', LAB/'workload_contract.py']
    hashes={str(path.relative_to(LAB)):hashlib.sha256(path.read_bytes()).hexdigest() for path in source}
    plan=schedule(args.seed,args.repeats)
    report={'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'seed':args.seed,'prefix':args.prefix,'repeats':args.repeats,'awg_profile':args.awg_profile,
            'images':images,'source_sha256':hashes,'plan':plan,'runs':[],
            'strict_cross_participant_comparison':'rejected',
            'limitations':['Rogue and Xray use SNI blocking; AWG uses unconditional UDP drop, not a DPI classifier',
              'Xray and HTTPS use same SNI but separate routes; Rogue HTTPS uses different SNI and backend',
              'Rogue uses a warmed TUN, Xray starts a new outer TCP/TLS per app session, AWG records first and second sessions',
              'AWG uses fixed TCP adapters, unlike Rogue; no common app UDP path, no meaningful ranking',
              'different routes and ports leak group identity; one HTTPS stack is not representative of ordinary traffic',
              'small local functional runs do not estimate reliability, false-positive rates, real DPI, internet or Windows']}
    manifest=out/'manifest.json'
    def save():
        tmp=out/'.manifest.tmp'; tmp.write_text(json.dumps(report,indent=2,ensure_ascii=False)); os.chmod(tmp,0o600); os.replace(tmp,manifest)
    save()
    for index,case in enumerate(plan,1):
        kind=case['kind']; name=f'{index:02d}-{kind}-block{case["block"]}'
        child=out/(name+'.json' if kind=='xray' else name)
        raw_path=child if kind=='xray' else child/'manifest.json'
        report['current']={**case,'report':str(raw_path.relative_to(out))}; save()
        print(f'[{index}/{len(plan)}] {kind} block {case["block"]}',flush=True)
        began=time.monotonic(); exit_code=None; error=None
        try:
            proc=subprocess.run(child_command(case,args,child),stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,timeout=600)
            exit_code=proc.returncode
            if exit_code: error=proc.stderr[-1200:] or 'child returned nonzero'
        except subprocess.TimeoutExpired: error='child timed out; cleanup is not confirmed'
        entry={**case,'report':str(raw_path.relative_to(out)),'exit_code':exit_code,
               'duration_seconds':round(time.monotonic()-began,3),'verified':False,'cleanup_ok':None}
        if error: entry['error']=error
        try:
            raw=json.loads(raw_path.read_text())
            verified,clean,details=assess(kind,raw,raw_path,images)
            entry.update(raw_status=raw.get('status'),cleanup_ok=clean,details=details,
                         report_sha256=hashlib.sha256(raw_path.read_bytes()).hexdigest())
            entry['verified']=exit_code==0 and verified
            if any(hashlib.sha256((LAB/name).read_bytes()).hexdigest()!=value for name,value in hashes.items()):
                entry['verified']=False; entry['error']='source changed during run'
        except (OSError,ValueError,TypeError,KeyError) as exc:
            entry['error']='report unavailable or invalid: '+type(exc).__name__
        report['runs'].append(entry); report.pop('current',None); save()
        print(f'    verified={entry["verified"]} cleanup={entry["cleanup_ok"]}',flush=True)
        if entry['cleanup_ok'] is not True:
            report['stopped_reason']='cleanup not confirmed; remaining runs not started'; break
    report['status']='descriptive_only' if len(report['runs'])==len(plan) and all(x['verified'] for x in report['runs']) else 'partial'
    save(); return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab-image',required=True); parser.add_argument('--xray-image',required=True); parser.add_argument('--awg-image',required=True)
    parser.add_argument('--prefix',default='10.249'); parser.add_argument('--seed',type=int,default=20261115)
    parser.add_argument('--repeats',type=int,default=1); parser.add_argument('--awg-profile',choices=('default','junk3'),default='junk3')
    parser.add_argument('--output-dir',type=Path,required=True)
    try:
        result=run(parser.parse_args())
        print(json.dumps({'status':result['status'],'runs':len(result['runs'])},ensure_ascii=False))
        sys.exit(0 if result['status']=='descriptive_only' else 1)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('dpi_compare: '+str(exc),file=sys.stderr); sys.exit(1)
