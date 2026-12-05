#!/usr/bin/env python3
"""Revalidate a completed descriptive manifest against its raw reports."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import analysis
import run


def audit(path):
    path=Path(path); report=json.loads(path.read_text()); root=path.parent.resolve()
    if (report.get('status')!='descriptive_only' or report.get('strict_cross_participant_comparison')!='rejected' or
        report.get('measurement_modes')!=analysis.MODES or type(report.get('per_load_per_tunnel')) is not int or not 1<=report['per_load_per_tunnel']<=20):
        raise ValueError('not a complete descriptive-only run')
    repeats=report['repeats']; seed=report['seed']; entries=report['runs']; per_cell=report['per_load_per_tunnel']
    plan=run.schedule(seed,repeats)
    if report.get('plan')!=plan or len(entries)!=len(plan): raise ValueError('missing or mismatched plan')
    projects=set(); hashes={}; collected=[]; signatures={}
    for case,entry in zip(plan,entries):
        if any(entry.get(key)!=case[key] for key in case) or entry.get('verified') is not True or entry.get('exit_code')!=0:
            raise ValueError('invalid or unverified run entry')
        name=entry['raw_report']; candidate=(root/name).resolve()
        if candidate.parent!=root or candidate.name!=name or name in hashes: raise ValueError('invalid or duplicate raw path')
        data=candidate.read_bytes(); raw=json.loads(data); hashes[name]=hashlib.sha256(data).hexdigest()
        rows=analysis.verify_report(case['kind'],raw)
        per=raw.get('per_cell') if case['kind']=='xray' else raw.get('workload_per_load')
        if per!=per_cell or entry.get('cleanup_ok') is not True or raw.get('cleanup_ok') is not True or raw.get('project') in projects or not raw.get('project'):
            raise ValueError('cleanup or project identity mismatch')
        projects.add(raw['project'])
        identity=run.signature(case['kind'],raw)
        if case['kind'] in signatures and signatures[case['kind']]!=identity: raise ValueError('mixed participant software identities')
        signatures[case['kind']]=identity
        images=report['images']
        if case['kind']=='rogue' and raw.get('image_id')!=images['lab']: raise ValueError('Rogue image differs')
        if case['kind']=='xray' and (raw.get('xray_image_id')!=images['xray'] or raw.get('lab_image_id')!=images['lab']): raise ValueError('Xray images differ')
        if case['kind']=='awg' and (raw.get('awg_image_id')!=images['awg'] or raw.get('lab_image_id')!=images['lab'] or raw.get('awg_profile')!=report['awg_profile'] or raw.get('peer_udp_probe',{}).get('status')!='pass'):
            raise ValueError('AWG images, profile or peer UDP probe differ')
        if (raw.get('seed')!=case['seed'] or entry.get('project')!=raw['project'] or entry.get('raw_status')!=raw.get('status') or
            entry.get('validated_rows')!=rows or entry.get('udp')!=analysis.udp_result(case['kind'],raw) or
            entry.get('software_identity')!=identity):
            raise ValueError('manifest differs from raw report')
        if 'observed_sessions' in entry and entry['observed_sessions']!=run.observed_sessions(case['kind'],raw):
            raise ValueError('raw observed outcomes differ from source')
        collected.append(entry)
    if report.get('summary')!=analysis.summarize(collected,repeats,per_cell): raise ValueError('summary differs from validated rows')
    if 'observed_outcomes' in report and report['observed_outcomes']!=run.observed_summary(collected,repeats,per_cell):
        raise ValueError('raw observed outcome summary differs')
    current={label:hashlib.sha256(file.read_bytes()).hexdigest()==report[key]
             for label,file,key in [('runner',Path(run.__file__),'runner_sha256'),('analyzer',Path(analysis.__file__),'analyzer_sha256')]}
    return {'schema':1,'status':'pass','meaning':'raw reports and descriptive summary are consistent; not a fair comparison audit',
            'manifest_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'raw_sha256':hashes,
            'reports_verified':len(hashes),'current_code_hash_matches':current,
            'audit_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--manifest',required=True,type=Path); parser.add_argument('--output',required=True,type=Path)
    try:
        args=parser.parse_args(); result=audit(args.manifest)
        with args.output.open('x') as f: json.dump(result,f,indent=2,ensure_ascii=False); f.write('\n')
        print(json.dumps({'status':result['status'],'reports_verified':result['reports_verified'],'current_code_hash_matches':result['current_code_hash_matches']}))
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('triad_audit: '+str(exc),file=sys.stderr); sys.exit(1)
