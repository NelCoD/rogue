#!/usr/bin/env python3
"""Common pass/drop experiment with ordinary controls and bounded cost metrics."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
sys.path.insert(0,str(LAB)); sys.path.insert(0,str(HERE))
from awg_lab.run import ensure_image,ensure_subnets,local_docker
from dpi_compare.run import schedule,XRAY_ISOLATION
from dpi_udp_awg.run import check_counters
from xray_compare.run import shared_case_valid
import summary
import workload_contract


def child_command(case,args,target):
    common=['--prefix',args.prefix,'--seed',str(case['seed']),'--shared-policy']
    if getattr(args,'bulk',False): common.append('--bulk')
    if case['kind']=='rogue':
        return [sys.executable,str(LAB/'dpi_tcp_poc'/'run.py'),'--image',args.lab_image,
                '--repeats','1','--output-dir',str(target),*common]
    if case['kind']=='awg':
        return [sys.executable,str(LAB/'dpi_udp_awg'/'run.py'),'--lab-image',args.lab_image,
                '--awg-image',args.awg_image,'--awg-profile',args.awg_profile,'--repeats','1',
                '--output-dir',str(target),*common]
    return [sys.executable,str(LAB/'xray_compare'/'run.py'),'--lab-image',args.lab_image,
            '--xray-image',args.xray_image,'--per-cell','1','--output',str(target),*common]


def sources_match(sources):
    if not isinstance(sources,dict) or not sources: return False
    for name,digest in sources.items():
        path=(LAB/name).resolve()
        if not path.is_relative_to(LAB.resolve()) or not path.is_file(): return False
        if hashlib.sha256(path.read_bytes()).hexdigest()!=digest: return False
    return True


def cost_values(metrics):
    delta=metrics.get('delta',{}) if isinstance(metrics,dict) else {}
    if delta.get('status')!='ok': return None,None
    cpu=delta.get('peer_cpu_ns'); net=delta.get('peer_ethernet_bytes')
    if type(cpu) is not int or type(net) is not int or cpu<0 or net<0: return None,None
    return cpu,net


def row_base(case,mode,application,control,metrics,state,valid):
    cpu,net=cost_values(metrics)
    return {**case,'mode':mode,'verified':bool(valid and cpu is not None and net is not None),
            'application_outcome':application.get('application_outcome',application.get('outcome')),
            'control_outcome':control.get('application_outcome',control.get('outcome')),
            'first_verified_ms':application.get('first_verified_ms'),
            'session_duration_ms':application.get('session_duration_ms'),
            'measurement_mode':state,'peer_cpu_ns':cpu,'peer_ethernet_bytes':net}


def add_visibility(row,unit,candidate,control):
    def valid(value): return type(value) is int and value>0
    row.update(visible_unit=unit,
               candidate_first_unit_bytes=candidate if valid(candidate) else None,
               control_first_unit_bytes=control if valid(control) else None,
               candidate_gt_1024=(candidate>1024) if valid(candidate) else None,
               control_gt_1024=(control>1024) if valid(control) else None)
    return row


def first_record(entry):
    events=entry.get('observer_events')
    # Multiple Xray retry events are distinct connections; no single one may be
    # attributed as the session's representative first record.
    return events[0].get('first_record_bytes') if isinstance(events,list) and len(events)==1 and isinstance(events[0],dict) else None


def bulk_result(application,metrics,state,expected):
    cpu,net=cost_values(metrics)
    outcome=application.get('application_outcome',application.get('outcome'))
    duration=application.get('session_duration_ms')
    useful=application.get('useful_down')
    valid=(application.get('load')=='large' and outcome==expected and cpu is not None and net is not None
           and type(duration) in (int,float) and 0<duration<600000)
    if expected=='success': valid=valid and useful==len(workload_contract.BODIES['/large'])
    speed=round(useful/(duration*1000),3) if valid and expected=='success' else None
    return {'outcome':outcome,'measurement_mode':state,'session_duration_ms':duration,
            'first_verified_ms':application.get('first_verified_ms'),'verified_useful_down_bytes':useful if valid and outcome=='success' else None,
            'useful_MB_per_second':speed,'peer_cpu_ns':cpu,'peer_ethernet_bytes':net,'verified':bool(valid)}


def assess(case,raw,path,images,bulk=False):
    kind=case['kind']; rows=[]
    if kind=='xray':
        clean=raw.get('cleanup_ok') is True
        entries=(raw.get('shared_experiment') or {}).get('cases',[])
        pairs={(x.get('mode'),x.get('group'),x.get('load','short')) for x in entries if isinstance(x,dict)}
        expected={(mode,group,'short') for mode in ('pass','drop') for group in ('xray','https')}
        if bulk: expected|={(mode,'xray','large') for mode in ('pass','drop')}
        checks=raw.get('isolation_checks')
        parent=(clean and raw.get('status')=='ok' and raw.get('probes_complete') is True
                and raw.get('lab_image_id')==images['lab'] and raw.get('xray_image_id')==images['xray']
                and raw.get('runner_sha256')==hashlib.sha256((LAB/'xray_compare'/'run.py').read_bytes()).hexdigest()
                and raw.get('resource_metrics_sha256')==hashlib.sha256((LAB/'resource_metrics.py').read_bytes()).hexdigest()
                and raw.get('app_sha256')==hashlib.sha256((LAB/'lab.py').read_bytes()).hexdigest()
                and raw.get('workload_alignment_verified') is True
                and (raw.get('shared_experiment') or {}).get('status')=='pass'
                and isinstance(checks,dict) and set(checks)==XRAY_ISOLATION and all(x is True for x in checks.values())
                and len(entries)==len(expected) and pairs==expected)
        for mode in ('pass','drop'):
            candidate=next((x for x in entries if x.get('mode')==mode and x.get('group')=='xray' and x.get('load','short')=='short'),None)
            control=next((x for x in entries if x.get('mode')==mode and x.get('group')=='https' and x.get('load','short')=='short'),None)
            if not candidate or not control: continue
            valid=parent and all(x.get('passed') is True and x.get('observer_match_count')==len(x.get('observer_events',[]))
                and shared_case_valid(x,x.get('application',{}),x.get('observer_events')) for x in (candidate,control))
            row=row_base(case,mode,candidate.get('application',{}),control.get('application',{}),
                         candidate.get('resource_metrics',{}),'cold_transport_tcp_session',valid)
            row=add_visibility(row,'TLS first record',first_record(candidate),first_record(control))
            candidate_events=candidate.get('observer_events')
            if isinstance(candidate_events,list) and len(candidate_events)>1:
                row['candidate_first_unit_status']='ambiguous_multiple_events'
            if bulk:
                item=next((x for x in entries if x.get('mode')==mode and x.get('group')=='xray' and x.get('load')=='large'),None)
                app=item.get('application',{}) if item else {}
                row['bulk']=bulk_result(app,item.get('resource_metrics',{}) if item else {},'cold_transport_tcp_session','success' if mode=='pass' else 'error')
                row['bulk']['verified']=bool(row['bulk']['verified'] and item and item.get('passed') is True and
                    item.get('observer_match_count')==len(item.get('observer_events',[])) and
                    shared_case_valid(item,app,item.get('observer_events')))
                row['verified']=row['verified'] and row['bulk']['verified']
            rows.append(row)
        return clean,rows
    entries=raw.get('cases',[])
    clean=(raw.get('status') in ('pass','partial') and raw.get('current') is None and bool(entries)
           and all(isinstance(x,dict) and x.get('cleanup_ok') is True for x in entries))
    image_ok=(raw.get('image_id')==images['lab'] if kind=='rogue' else raw.get('images')=={'lab':images['lab'],'awg':images['awg']})
    parent=(clean and raw.get('status')=='pass' and raw.get('shared_policy') is True and image_ok
            and len(entries)==2 and {x.get('mode') for x in entries}=={'pass','drop'}
            and (not bulk or raw.get('bulk') is True) and sources_match(raw.get('source_sha256')))
    for entry in entries:
        mode=entry.get('mode'); rel=entry.get('report',''); child=(path.parent/rel).resolve()
        if mode not in ('pass','drop') or not child.is_relative_to(path.parent.resolve()) or not child.is_file(): continue
        detail=json.loads(child.read_text()); outcome='success' if mode=='pass' else 'error'
        valid=parent and entry.get('status')=='pass' and detail.get('status')=='pass' and detail.get('cleanup_ok') is True
        if kind=='rogue':
            action='pass' if mode=='pass' else 'blocked'
            expected=[(name,action,'known') for name in ('control.local','rogue-server','web.local','rogue-server')]
            events=detail.get('observer_events',[])
            got=[(x.get('sni'),x.get('action'),x.get('observation')) for x in events if isinstance(x,dict)]
            control=detail.get('https_control',{}); application=detail.get('workload',{})
            valid=(valid and got==expected and detail.get('direct_underlay_bypass')=='unreachable'
                   and detail.get('app_direct_resource_bypass')=='unreachable' and detail.get('resource_direct_positive') is True
                   and detail.get('https_direct_positive',{}).get('outcome')=='success'
                   and application.get('outcome')==outcome and control.get('outcome')==outcome)
            row=row_base(case,mode,application,control,detail.get('resource_metrics',{}),
                         'warm_tunnel_tcp_session' if mode=='pass' else 'tunnel_setup_blocked',valid)
            if bulk:
                row['bulk']=bulk_result(detail.get('bulk_workload',{}),detail.get('bulk_metrics',{}),
                    'warm_tunnel_tcp_session' if mode=='pass' else 'tunnel_setup_blocked',outcome)
                row['verified']=row['verified'] and row['bulk']['verified']
            rows.append(add_visibility(row,'TLS first record',events[3].get('first_record_bytes') if len(events)>3 and isinstance(events[3],dict) else None,
                                      events[2].get('first_record_bytes') if len(events)>2 and isinstance(events[2],dict) else None))
        else:
            sessions=detail.get('sessions',[]); metrics=(detail.get('resource_metrics') or {}).get('sessions',[])
            application=sessions[0] if sessions else {}; control=detail.get('udp_control',{})
            obs=detail.get('observer',{})
            control_obs={'event':'stopped','mode':mode,'directions':obs.get('control_directions')}
            valid=(valid and detail.get('app_direct_bypass')=='unreachable' and detail.get('resource_direct_positive') is True
                   and detail.get('udp_control_direct_positive',{}).get('outcome')=='success'
                   and control.get('outcome')==outcome and len(sessions)==2 and len(metrics)==2
                   and all(x.get('outcome')==outcome for x in sessions) and check_counters(mode,obs)
                   and check_counters(mode,control_obs))
            row=row_base(case,mode,application,control,metrics[0] if metrics else {},application.get('measurement_mode'),valid)
            if bulk:
                item=sessions[1] if len(sessions)>1 else {}
                row['bulk']=bulk_result(item,metrics[1] if len(metrics)>1 else {},item.get('measurement_mode'),outcome)
                row['verified']=row['verified'] and row['bulk']['verified']
            rows.append(add_visibility(row,'UDP first datagram',obs.get('first_candidate_datagram_bytes'),
                                       obs.get('first_control_datagram_bytes')))
    return clean,rows


def run(args):
    if args.output_dir.exists() or not args.output_dir.parent.is_dir(): raise ValueError('output-dir must be new')
    if not 1<=args.repeats<=20: raise ValueError('repeats must be 1..20')
    images={'lab':args.lab_image,'xray':args.xray_image,'awg':args.awg_image}
    local_docker()
    for image in images.values(): ensure_image(image)
    ensure_subnets(args.prefix)
    output=args.output_dir.absolute(); output.mkdir(mode=0o700)
    sources=[HERE/'run.py',HERE/'summary.py',LAB/'resource_metrics.py',LAB/'dpi_tcp_poc'/'run.py',
             LAB/'dpi_tcp_poc'/'observer.py',LAB/'dpi_tcp_poc'/'web_probe.py',LAB/'dpi_udp_awg'/'run.py',
             LAB/'dpi_udp_awg'/'observer.py',LAB/'dpi_udp_awg'/'udp_control.py',LAB/'xray_compare'/'run.py',LAB/'lab.py',LAB/'workload_contract.py']
    hashes={str(p.relative_to(LAB)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    plan=schedule(args.seed,args.repeats)
    report={'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'prefix':args.prefix,'seed':args.seed,'repeats':args.repeats,'images':images,'awg_profile':args.awg_profile,'bulk':args.bulk,
            'source_sha256':hashes,'plan':plan,'runs':[],'rows':[],
            'observer_policy':{'pass':'forward all observed flows','drop':'deny all observed flows on the outer transport'},
            'offline_observer_rule':{'name':'first_visible_unit_gt_1024_v1','threshold_bytes':1024,
               'effect':'observation only; no live action','unknown':'missing or invalid unit size remains unknown',
               'limitation':'TLS record and UDP datagram are different units; no IP packet claims'},
            'strict_cross_participant_comparison':'rejected',
            'limitations':['common policy is unconditional blocking, not a protocol classifier',
              'Rogue/Xray control is HTTPS; AWG control is UDP echo; endpoints and routes identify traffic',
              'first AWG session is not prewarmed; Rogue tunnel is warm; Xray uses new outer TLS per session',
              'peer cgroup CPU and ethernet RX/TX cover all peer interfaces, including multiple boundaries; no wire overhead inference',
              'snapshots are sequential and include API/probe overhead; small samples cannot estimate availability or p95',
              'ordinary controls are not representative of browsers, QUIC, DNS or real networks']}
    path=output/'manifest.json'
    def save():
        report['summary']=summary.summarize(plan,report['rows'])
        tmp=output/'.manifest.tmp'; tmp.write_text(json.dumps(report,indent=2,ensure_ascii=False)); os.chmod(tmp,0o600); os.replace(tmp,path)
    save()
    for index,case in enumerate(plan,1):
        kind=case['kind']; name=f'{index:02d}-{kind}-block{case["block"]}'
        target=output/(name+'.json' if kind=='xray' else name)
        raw_path=target if kind=='xray' else target/'manifest.json'
        report['current']={**case,'report':str(raw_path.relative_to(output))}; save()
        print(f'[{index}/{len(plan)}] {kind} block {case["block"]}',flush=True)
        began=time.monotonic(); exit_code=None; error=None
        try:
            process=subprocess.run(child_command(case,args,target),stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,timeout=600)
            exit_code=process.returncode
            if exit_code: error=process.stderr[-1200:] or 'child returned nonzero'
        except subprocess.TimeoutExpired: error='child timed out; cleanup unknown'
        entry={**case,'report':str(raw_path.relative_to(output)),'exit_code':exit_code,'cleanup_ok':None,
               'duration_seconds':round(time.monotonic()-began,3),'verified':False}
        if error: entry['error']=error
        try:
            raw=json.loads(raw_path.read_text()); clean,rows=assess(case,raw,raw_path,images,args.bulk)
            unchanged=sources_match(hashes)
            entry.update(raw_status=raw.get('status'),cleanup_ok=clean,
                         report_sha256=hashlib.sha256(raw_path.read_bytes()).hexdigest())
            if exit_code!=0 or not unchanged:
                for row in rows: row['verified']=False
            entry['verified']=exit_code==0 and unchanged and len(rows)==2 and all(row['verified'] for row in rows)
            if not unchanged: entry['error']='source changed during run'
            report['rows'].extend(rows)
        except (OSError,ValueError,TypeError,KeyError) as exc:
            entry['error']='report unavailable or invalid: '+type(exc).__name__
        report['runs'].append(entry); report.pop('current',None); save()
        print(f'    verified={entry["verified"]} cleanup={entry["cleanup_ok"]}',flush=True)
        if entry['cleanup_ok'] is not True:
            report['stopped_reason']='cleanup unconfirmed; remaining projects not started'; break
    report['status']='descriptive_only' if len(report['runs'])==len(plan) and all(x['verified'] for x in report['runs']) else 'partial'
    save(); return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lab-image',required=True); p.add_argument('--xray-image',required=True); p.add_argument('--awg-image',required=True)
    p.add_argument('--prefix',default='10.249'); p.add_argument('--seed',type=int,default=20261115)
    p.add_argument('--repeats',type=int,default=2); p.add_argument('--awg-profile',choices=('default','junk3'),default='junk3')
    p.add_argument('--bulk',action='store_true',help='also measure a separate large HTTP session')
    p.add_argument('--output-dir',type=Path,required=True)
    try:
        value=run(p.parse_args()); print(json.dumps({'status':value['status'],'runs':len(value['runs'])},ensure_ascii=False))
        sys.exit(0 if value['status']=='descriptive_only' else 1)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('shared_compare: '+str(exc),file=sys.stderr); sys.exit(1)
