#!/usr/bin/env python3
"""Compare only matched cold/cold or warm/warm packet observations."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

LAB=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(LAB))
from packet_dataset.analyze import features,fit_rule,confusion,balanced,rates
from packet_dataset import scenarios
import workload_contract

LOADS=tuple(scenarios.LOADS)
XGROUPS=('xray','https1','https2','https12','node_https1')
GROUPS=(*XGROUPS,'http3','rogue','awg')
PAIRS={'xray_vs_https':('xray',('https1','https2','https12','node_https1')),
       'rogue_vs_https':('rogue',('https1','https2','https12','node_https1')),
       'awg_vs_http3':('awg',('http3',))}


def add_case(result,case,project,repetition,source):
    group,phase,load=case['group'],case['phase'],case['load']
    raw=case.get('capture_raw') or {}; cap=case.get('capture') or {}; app=case.get('application') or {}
    ok=(case.get('status')=='observed' and raw.get('schema')=='rogue-aligned-packet-v1' and
        cap.get('schema')=='rogue-aligned-packet-v1' and raw.get('quality')=='no_known_capture_loss' and
        cap.get('phase_check')=='valid' and app.get('outcome')=='success')
    if group in XGROUPS or group=='http3':
        ok=ok and app.get('prewarm_verified')==(phase=='warm') and app.get('connection_reused')==(phase=='warm')
        expected_bytes=len(workload_contract.BODIES[scenarios.LOADS[load]['path']])*scenarios.LOADS[load]['requests']
        ok=ok and app.get('verified_bytes')==expected_bytes
        checkpoints=raw.get('checkpoints') or []
        required=2 if phase=='warm' else 1
        ok=ok and raw.get('drain_complete') is True and len(checkpoints)==required
        ok=ok and all(x.get('drain_complete') is True and x.get('number')==i for i,x in enumerate(checkpoints,1))
        if len(checkpoints)==required:
            ok=ok and case.get('phase_end_checkpoint_ns')==checkpoints[-1].get('time_ns')
            if phase=='warm': ok=ok and case.get('phase_start_checkpoint_ns')==checkpoints[0].get('time_ns')
            try:
                start=int(case['phase_start_checkpoint_ns']) if phase=='warm' else int(app['start_ns'])
                end=int(case['phase_end_checkpoint_ns'])
                ok=ok and cap.get('capture_origin_ns')==start and cap.get('capture_duration_ns')==end-start
                ok=ok and raw['capture_origin_ns']<=start<end<=raw['capture_origin_ns']+raw['capture_duration_ns']
            except (KeyError,TypeError,ValueError): ok=False
    else:
        ok=ok and case.get('prewarm_verified')==(phase=='warm')
        expected_bytes=len(workload_contract.BODIES[scenarios.LOADS[load]['path']])*scenarios.LOADS[load]['requests']
        ok=ok and app.get('useful_down')==expected_bytes
    if group in (*XGROUPS,'rogue'):
        flags=[p.get('tcp_flags') for p in cap.get('packets',[])]
        valid_flags=len(cap.get('flows',[]))==1 and bool(flags) and all(isinstance(f,dict) and set(f)=={'syn','ack','fin','rst'} and
                                       all(type(v) is bool for v in f.values()) and not f['fin'] and not f['rst'] for f in flags)
        if valid_flags:
            valid_flags=(flags[0]['syn'] and not flags[0]['ack']) if phase=='cold' else not any(f['syn'] for f in flags)
        ok=ok and valid_flags
    negotiated=app.get('negotiated') or {}
    if group=='https1': ok=ok and negotiated.get('alpn')=='http/1.1' and negotiated.get('tls')=='TLSv1.3'
    if group=='https2': ok=ok and negotiated.get('alpn')=='h2' and negotiated.get('tls')=='TLSv1.3'
    if group=='https12': ok=ok and negotiated.get('alpn')=='http/1.1' and negotiated.get('tls')=='TLSv1.2'
    if group=='node_https1': ok=ok and negotiated.get('alpn')=='http/1.1' and bool(app.get('runtime',{}).get('node'))
    if group=='http3': ok=ok and negotiated.get('alpn')=='h3' and app.get('application_protocol')=='HTTP/3'
    if not ok: raise ValueError('incomplete or ambiguous aligned sample: '+source)
    result.append({'group':group,'phase':phase,'load':load,'project':project,'repetition':repetition,
                   'source':source,'features':features(cap),'offloads':cap.get('observed_interface_offloads'),
                   'application_protocol':app.get('application_protocol'), 'negotiated':app.get('negotiated'),
                   'drain_complete':raw.get('drain_complete'),
                   'last_packet_to_stop_ms':(raw['capture_duration_ns']-max(p['capture_elapsed_ns'] for p in raw['packets']))/1e6,
                   'phase_check':cap['phase_check']})


def load_xray(paths):
    rows=[]
    for rep,path in enumerate(paths,1):
        r=json.loads(path.read_text()); a=r.get('aligned',{})
        if r.get('status')!='ok' or r.get('cleanup_ok') is not True or a.get('status')!='pass' or a.get('scenario_sha256')!=scenarios.SHA256:
            raise ValueError('incomplete Xray project: '+str(path))
        expected={(g,p,l):1 for g in XGROUPS for p in ('cold','warm') for l in LOADS}
        if Counter((x.get('group'),x.get('phase'),x.get('load')) for x in a.get('cases',[]))!=expected:
            raise ValueError('missing or duplicate Xray/HTTPS sample')
        for case in a['cases']: add_case(rows,case,r['project'],rep,str(path))
    return rows


def load_manifest(path,kind):
    m=json.loads(path.read_text()); rows=[]
    if m.get('status')!='pass' or m.get('scenario_sha256')!=scenarios.SHA256: raise ValueError('incomplete manifest: '+str(path))
    for entry in m['cases']:
        if entry.get('status')!='pass' or entry.get('cleanup_ok') is not True: raise ValueError('unclean or failed project')
        child=(path.parent/entry['report']).resolve()
        if not child.is_relative_to(path.parent.resolve()): raise ValueError('report outside dataset')
        r=json.loads(child.read_text())
        if r.get('status')!='pass' or r.get('cleanup_ok') is not True: raise ValueError('invalid child report')
        if kind=='http3':
            local_loads=m.get('loads',('short','large','idle3'))
            expected={('http3',p,l):1 for p in ('cold','warm') for l in local_loads}
        else:
            expected={(entry['group'],p,entry['load']):1 for p in ('cold','warm')}
        if Counter((x.get('group'),x.get('phase'),x.get('load')) for x in r['cases'])!=expected:
            raise ValueError('missing or duplicate child sample')
        if (kind=='http3' or entry.get('group')=='awg') and r.get('observer_crosscheck',{}).get('status')!='match':
            raise ValueError('UDP observer cross-check failed')
        for case in r['cases']: add_case(rows,case,r['project'],entry['repetition'],str(child))
    return rows


def analyze(rows):
    counts=Counter((r['group'],r['phase'],r['load'],r['repetition']) for r in rows)
    expected={(g,p,l,rep):1 for g in GROUPS for p in ('cold','warm') for l in LOADS for rep in (1,2)}
    if counts!=expected: raise ValueError('dataset must contain exactly two repeats per group/phase/load')
    project_reps={}
    for row in rows:
        project_reps.setdefault(row['project'],set()).add(row['repetition'])
    if any(len(rep)!=1 for rep in project_reps.values()): raise ValueError('project leaks across train/test')
    results={}
    for name,(positive,negative) in PAIRS.items():
        for phase in ('cold','warm'):
            chosen=[r for r in rows if r['phase']==phase and r['group'] in (positive,*negative)]
            train=[r for r in chosen if r['repetition']==1]; test=[r for r in chosen if r['repetition']==2]
            rule=fit_rule(train,positive)
            counts=confusion(test,positive,rule['feature'],rule['threshold'],rule['positive_when']=='greater')
            rule.update(test_confusion=counts,test_balanced_accuracy=balanced(counts),test_rates=rates(counts))
            results[name+'/'+phase]={'positive':positive,'negative':list(negative),'train_n':len(train),'test_n':len(test),'rule':rule}
    # A threshold selected in the previous dataset, evaluated unchanged on all
    # aligned samples; this is explicitly not fitted to these observations.
    prior={}
    for phase in ('cold','warm'):
        selected=[r for r in rows if r['phase']==phase and r['group'] in ('rogue','https1','https2','https12','node_https1')]
        c=confusion(selected,'rogue','first_ip_bytes',98,True)
        prior[phase]={'threshold_bytes':98,'rule':'first_ip_bytes > 98','counts':c,'rates':rates(c)}
    return {'schema':'rogue-aligned-analysis-v1','samples':rows,'comparisons':results,'prior_rogue_rule':prior,
            'scenario_sha256':scenarios.SHA256,
            'analysis_source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'limits':['very small dataset; same host, servers and versions',
                      'HTTPS clients and paths differ from VPN paths',
                      'HTTPS controls use Python/OpenSSL and Node/OpenSSL, not real browsers',
                      'warm phases align the outer transport; inner TCP/HTTP stream lifetimes differ',
                      'response bodies and request counts are aligned but request headers and framing vary by client',
                      'HTTP/3 uses aioquic and is not a browser implementation',
                      'packet timing is userspace, and offload changes segment sizes',
                      'tunnel samples use an earlier observer with a settling period but no explicit drain confirmation',
                      'AWG warm state is inferred from verified prior traffic and unchanged peers, not decoded handshake']}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--xray',type=Path,nargs=2,required=True)
    p.add_argument('--tunnels',type=Path,action='append',required=True); p.add_argument('--http3',type=Path,action='append',required=True)
    p.add_argument('--output',type=Path,required=True); args=p.parse_args()
    if args.output.exists(): raise ValueError('output exists')
    rows=load_xray(args.xray)
    for path in args.tunnels: rows+=load_manifest(path,'tunnels')
    for path in args.http3: rows+=load_manifest(path,'http3')
    result=analyze(rows)
    with args.output.open('x') as stream: json.dump(result,stream,ensure_ascii=False,indent=2,allow_nan=False)
    print(json.dumps({'samples':len(rows),'comparisons':result['comparisons'],'prior_rogue_rule':result['prior_rogue_rule']}))


if __name__=='__main__': main()
