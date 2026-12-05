#!/usr/bin/env python3
"""Revalidate a completed shared-observer series against raw reports."""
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


def audit(manifest):
    root=manifest.parent.resolve(); data=json.loads(manifest.read_text())
    if (data.get('status')!='descriptive_only' or data.get('strict_cross_participant_comparison')!='rejected'
            or data.get('current') is not None or not run.sources_match(data.get('source_sha256'))):
        raise ValueError('incomplete manifest or changed sources')
    plan=run.schedule(data['seed'],data['repeats']); runs=data.get('runs',[])
    if data.get('plan')!=plan or len(runs)!=len(plan): raise ValueError('plan or run count mismatch')
    rows=[]; artifacts=[]
    for case,entry in zip(plan,runs):
        if any(entry.get(key)!=case[key] for key in ('block','kind','seed')): raise ValueError('run order mismatch')
        if entry.get('exit_code')!=0 or entry.get('verified') is not True or entry.get('cleanup_ok') is not True:
            raise ValueError('unverified run')
        path=(root/entry['report']).resolve()
        if not path.is_relative_to(root) or not path.is_file() or sha(path)!=entry.get('report_sha256'):
            raise ValueError('raw report missing or changed')
        raw=json.loads(path.read_text()); clean,observed=run.assess(case,raw,path,data['images'],data.get('bulk',False))
        if not clean or len(observed)!=2 or not all(x['verified'] for x in observed): raise ValueError('raw checks failed')
        rows.extend(observed)
        artifacts.append({'report':entry['report'],'sha256':sha(path)})
        if case['kind']!='xray':
            for child in raw.get('cases',[]):
                item=(path.parent/child['report']).resolve()
                if not item.is_relative_to(root) or not item.is_file(): raise ValueError('nested report missing')
                artifacts.append({'report':str(item.relative_to(root)),'sha256':sha(item)})
    if rows!=data.get('rows') or summary.summarize(plan,rows)!=data.get('summary'):
        raise ValueError('raw rows or summary differ')
    return {'status':'pass','manifest_sha256':sha(manifest),'audit_sha256':sha(Path(__file__)),
            'runs':len(runs),'rows':len(rows),'artifacts':artifacts,
            'scope':'data consistency only; not a security audit or proof of cross-protocol comparability'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',required=True,type=Path); p.add_argument('--output',required=True,type=Path)
    args=p.parse_args()
    try:
        if args.output.exists() or not args.output.parent.is_dir(): raise ValueError('output must be new')
        result=audit(args.manifest.resolve())
        fd=os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as stream: json.dump(result,stream,indent=2)
        print(json.dumps({'status':result['status'],'runs':result['runs'],'rows':result['rows']}))
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('shared_compare audit: '+str(exc),file=sys.stderr); sys.exit(1)
