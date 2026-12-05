#!/usr/bin/env python3
"""Recompute a completed series after the documented retry-attribution fix."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import run
import summary


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def reanalyze(manifest,audit_path):
    root=manifest.parent.resolve(); data=json.loads(manifest.read_text())
    prior=json.loads(audit_path.read_text())
    if prior.get('status')!='pass' or prior.get('manifest_sha256')!=sha(manifest):
        raise ValueError('prior audit does not match manifest')
    recorded={x['report']:x['sha256'] for x in prior.get('artifacts',[])}
    if len(recorded)!=len(prior.get('artifacts',[])): raise ValueError('duplicate audited artifact')
    for name,digest in recorded.items():
        item=(root/name).resolve()
        if not item.is_relative_to(root) or not item.is_file() or sha(item)!=digest:
            raise ValueError('an audited raw artifact changed')
    if data.get('status')!='descriptive_only' or data.get('strict_cross_participant_comparison')!='rejected' or data.get('current') is not None:
        raise ValueError('series is incomplete')
    changed=[]
    for name,old in data['source_sha256'].items():
        path=(run.LAB/name).resolve()
        if not path.is_relative_to(run.LAB.resolve()) or not path.is_file(): raise ValueError('source missing')
        new=sha(path)
        if new!=old: changed.append({'path':name,'during_run_sha256':old,'current_sha256':new})
    if [x['path'] for x in changed]!=['shared_compare/run.py']:
        raise ValueError('unexpected source changes; refusing reanalysis')
    plan=run.schedule(data['seed'],data['repeats']); entries=data.get('runs',[])
    if data.get('plan')!=plan or len(entries)!=len(plan): raise ValueError('plan mismatch')
    rows=[]; artifacts=[]
    for case,entry in zip(plan,entries):
        if any(entry.get(key)!=case[key] for key in ('block','kind','seed')):
            raise ValueError('run order mismatch')
        if entry.get('exit_code')!=0 or entry.get('verified') is not True or entry.get('cleanup_ok') is not True:
            raise ValueError('unverified run')
        path=(root/entry['report']).resolve()
        if not path.is_relative_to(root) or not path.is_file() or sha(path)!=entry.get('report_sha256'):
            raise ValueError('changed raw report')
        raw=json.loads(path.read_text()); clean,items=run.assess(case,raw,path,data['images'])
        if not clean or len(items)!=2 or not all(item['verified'] for item in items): raise ValueError('raw checks failed')
        rows.extend(items); artifacts.append({'report':entry['report'],'sha256':sha(path)})
        if case['kind']!='xray':
            for child in raw.get('cases',[]):
                nested=(path.parent/child['report']).resolve()
                if not nested.is_relative_to(root) or not nested.is_file(): raise ValueError('nested report missing')
                artifacts.append({'report':str(nested.relative_to(root)),'sha256':sha(nested)})
    oldrows=data.get('rows',[])
    ignored={'candidate_first_unit_bytes','candidate_gt_1024','candidate_first_unit_status'}
    if len(rows)!=len(oldrows): raise ValueError('row count changed')
    for old,new in zip(oldrows,rows):
        if {k:v for k,v in old.items() if k not in ignored}!={k:v for k,v in new.items() if k not in ignored}:
            raise ValueError('unexpected change outside candidate retry attribution')
    if {x['report'] for x in artifacts}!=set(recorded): raise ValueError('audit artifact set mismatch')
    return {'status':'pass','manifest_sha256':sha(manifest),'prior_audit_sha256':sha(audit_path),
            'reanalysis_sha256':sha(Path(__file__)),
            'source_changed_after_run':changed,'artifacts':artifacts,'rows':rows,
            'summary':summary.summarize(plan,rows),
            'explanation':'Multiple Xray observer events in one application session no longer select the first event; its single-size result is unknown.',
            'scope':'Consistency check and limited reanalysis; not a security audit or cross-protocol ranking.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest',required=True,type=Path); parser.add_argument('--audit',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    try:
        if args.output.exists() or not args.output.parent.is_dir(): raise ValueError('output must be new')
        result=reanalyze(args.manifest.resolve(),args.audit.resolve())
        fd=os.open(args.output,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'w') as stream: json.dump(result,stream,indent=2,ensure_ascii=False)
        print(json.dumps({'status':result['status'],'rows':len(result['rows'])}))
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('shared_compare reanalysis: '+str(exc),file=sys.stderr); sys.exit(1)
