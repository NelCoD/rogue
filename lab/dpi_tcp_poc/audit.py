#!/usr/bin/env python3
"""Verify selective Rogue reports without assuming the candidate outcome."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import run


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(manifest,allow_injected_failure=False):
    root=manifest.parent.resolve(); report=json.loads(manifest.read_text())
    injected=report.get('fixture_fault_after_workload') is True
    if report.get('shared_policy') is not False or (injected and not allow_injected_failure):
        raise ValueError('unsupported mode or injected failure not explicitly allowed')
    if report.get('status')!=('partial' if injected else 'pass'):
        raise ValueError('unexpected manifest status')
    sources=report.get('source_sha256')
    if not isinstance(sources,dict) or not sources: raise ValueError('source identities missing')
    for name,digest in sources.items():
        path=(run.LAB/name).resolve()
        if not path.is_relative_to(run.LAB.resolve()) or not path.is_file() or sha(path)!=digest:
            raise ValueError('source identity mismatch: '+str(name))
    rng=random.Random(report['seed']); plan=[]
    for block in range(1,report['repeats']+1):
        modes=['nonmatch','block']; rng.shuffle(modes)
        plan.extend({'block':block,'mode':mode} for mode in modes)
    entries=report.get('cases',[])
    if report.get('plan')!=plan or len(entries)!=len(plan) or report.get('current') is not None:
        raise ValueError('incomplete or inconsistent plan')
    audited=[]
    for planned,entry in zip(plan,entries):
        if any(entry.get(key)!=planned[key] for key in ('mode','block')) or entry.get('cleanup_ok') is not True:
            raise ValueError('case order or cleanup mismatch')
        path=(root/entry['report']).resolve()
        if not path.is_relative_to(root) or not path.is_file(): raise ValueError('missing case report')
        raw=json.loads(path.read_text())
        if (raw.get('mode')!=planned['mode'] or raw.get('cleanup_ok') is not True or
                raw.get('status')!=('fail' if injected else 'pass') or raw.get('candidate_activity_closed') is not True):
            raise ValueError('invalid case status or cleanup')
        if injected and raw.get('reason')!='intentional fixture failure after application result':
            raise ValueError('unexpected fault')
        if (raw.get('direct_underlay_bypass')!='unreachable' or raw.get('app_direct_resource_bypass')!='unreachable'
                or raw.get('resource_direct_positive') is not True or raw.get('https_control',{}).get('outcome')!='success'):
            raise ValueError('isolation or HTTPS control missing')
        observer=raw.get('observer_events',[]); accepts=raw.get('observer_accepts',[])
        if not run.verify_control_events(observer,report['prefix']+'.2.4',planned['mode'],accepts):
            raise ValueError('control observation invalid')
        candidate=run.assess_candidate(observer,report['prefix']+'.2.2',raw.get('workload',{}),raw.get('client_events',[]),accepts)
        if (raw.get('candidate')!=candidate or entry.get('candidate')!=candidate or not candidate['measurement_complete']):
            raise ValueError('candidate observation invalid or incomplete')
        if candidate['application_outcome']=='success' and raw['workload'].get('useful_down')!=24:
            raise ValueError('successful response was not fully checked')
        audited.append({'mode':planned['mode'],'block':planned['block'],'report':entry['report'],
                        'sha256':sha(path),'candidate':candidate})
    return {'status':'expected_fixture_failure' if injected else 'pass','manifest_sha256':sha(manifest),
            'audit_sha256':sha(Path(__file__)),'cases':audited,
            'scope':'report consistency only; not a security audit or real-world DPI test'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest',required=True,type=Path); parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--allow-injected-failure',action='store_true')
    args=parser.parse_args()
    try:
        if args.output.exists() or not args.output.parent.is_dir(): raise ValueError('output must be new')
        result=audit(args.manifest.resolve(),args.allow_injected_failure)
        fd=os.open(args.output,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'w') as stream: json.dump(result,stream,indent=2,ensure_ascii=False)
        print(json.dumps({'status':result['status'],'cases':len(result['cases'])}))
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('dpi_tcp_poc audit: '+str(exc),file=sys.stderr); sys.exit(1)
