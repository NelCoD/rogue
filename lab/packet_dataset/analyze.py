#!/usr/bin/env python3
"""Explore packet metadata with project-held-out threshold rules."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import statistics
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from packet_dataset import scenarios

FEATURES=('first_ip_bytes','packets','mean_ip_bytes','max_ip_bytes','observed_duration_ms',
          'max_gap_ms','burst_count','client_fraction')
COMPARISONS={'xray_vs_https':('xray',('https',)),
             'rogue_vs_https':('rogue',('https',)),
             'awg_vs_udp_quic':('awg',('udp','quic'))}


def features(capture):
    packets=capture['packets']; flows=capture['flows']
    if not packets or not flows: raise ValueError('empty capture')
    sizes=[p['ip_bytes'] for p in packets]
    times=[p['capture_elapsed_ns'] for p in packets]
    gaps=[p['interarrival_ns'] for p in packets if p['interarrival_ns'] is not None]
    return {'first_ip_bytes':sizes[0], 'packets':len(sizes),'mean_ip_bytes':sum(sizes)/len(sizes),
            'max_ip_bytes':max(sizes),'observed_duration_ms':(max(times)-min(times))/1e6,
            'max_gap_ms':max(gaps)/1e6 if gaps else 0,
            'burst_count':sum(len(f['bursts']) for f in flows),
            'client_fraction':sum(p['direction']=='client_to_server' for p in packets)/len(packets)}


def sample(group,load,project,case,source):
    cap=case.get('capture') or {}
    if (case.get('status')!='observed' or cap.get('quality')!='no_known_capture_loss' or
            cap.get('schema')!='rogue-packet-observation-v1'):
        return {'group':group,'load':load,'project':project,'source':source,'status':'unknown'}
    return {'group':group,'load':load,'project':project,'source':source,'status':'observed',
            'measurement_mode':case.get('measurement_mode'),'features':features(cap),
            'offloads':cap.get('observed_interface_offloads'), 'kernel':cap.get('kernel')}


def load_xray(paths):
    result=[]
    for path in paths:
        data=json.loads(path.read_text()); dataset=data.get('packet_dataset',{})
        if data.get('status')!='ok' or not data.get('cleanup_ok') or dataset.get('status')!='pass':
            raise ValueError('Xray project incomplete: '+str(path))
        if dataset.get('scenario_sha256')!=scenarios.SHA256:
            raise ValueError('Xray workload specification mismatch')
        counts=Counter((c.get('group'),c.get('load')) for c in dataset['cases'])
        expected={(g,l):data['per_cell'] for g in ('xray','https') for l in scenarios.LOADS}
        if counts!=expected: raise ValueError('Xray dataset missing or duplicate workload')
        result.extend(sample(c['group'],c['load'],data['project'],c,str(path)) for c in dataset['cases'])
    return result


def load_manifest(path,kind):
    manifest=json.loads(path.read_text()); result=[]
    if manifest.get('status')!='pass': raise ValueError('manifest incomplete: '+str(path))
    for entry in manifest['cases']:
        if entry.get('status')!='pass' or entry.get('cleanup_ok') is not True:
            raise ValueError('failed or unclean case')
        detail_path=(path.parent/entry['report']).resolve()
        if not detail_path.is_relative_to(path.parent.resolve()): raise ValueError('report outside dataset')
        detail=json.loads(detail_path.read_text())
        dataset=detail.get('packet_dataset',{})
        if kind in ('rogue','awg'):
            if not dataset: continue
            if dataset.get('status')!='pass': raise ValueError('incomplete VPN dataset')
            if dataset.get('scenario_sha256')!=scenarios.SHA256: raise ValueError('VPN workload specification mismatch')
            cases=dataset['cases']
        else:
            if detail.get('crosscheck',{}).get('status')!='match': raise ValueError('UDP/QUIC crosscheck failed')
            if detail.get('scenario_sha256')!=scenarios.SHA256: raise ValueError('control workload specification mismatch')
            cases=detail['cases']
        expected_group=kind if kind in ('rogue','awg') else entry['kind']
        if Counter((c.get('group'),c.get('load')) for c in cases)!={(expected_group,l):1 for l in scenarios.LOADS}:
            raise ValueError('dataset missing or duplicate workload')
        result.extend(sample(c['group'],c['load'],detail['project'],c,str(path.parent/entry['report'])) for c in cases)
    return result


def confusion(rows,positive,feature,threshold,above):
    counts={'tp':0,'fn':0,'fp':0,'tn':0}
    for row in rows:
        predicted=(row['features'][feature]>threshold)==above
        actual=row['group']==positive
        counts['tp' if predicted and actual else 'fp' if predicted else 'fn' if actual else 'tn']+=1
    return counts


def balanced(counts):
    p=counts['tp']+counts['fn']; n=counts['fp']+counts['tn']
    return (counts['tp']/p+counts['tn']/n)/2 if p and n else None


def rates(counts):
    positives=counts['tp']+counts['fn']; negatives=counts['fp']+counts['tn']
    predicted=counts['tp']+counts['fp']
    return {'false_positive_rate':counts['fp']/negatives if negatives else None,
            'recall':counts['tp']/positives if positives else None,
            'precision':counts['tp']/predicted if predicted else None}


def fit_rule(rows,positive):
    best=None
    for feature in FEATURES:
        values=sorted({row['features'][feature] for row in rows})
        thresholds=[values[0]-1]+[(a+b)/2 for a,b in zip(values,values[1:])]+[values[-1]]
        for threshold in thresholds:
            for above in (True,False):
                counts=confusion(rows,positive,feature,threshold,above); score=balanced(counts)
                if score is not None and (best is None or score>best['train_balanced_accuracy']):
                    best={'feature':feature,'threshold':threshold,'positive_when':'greater' if above else 'less_or_equal',
                          'train_balanced_accuracy':score,'train_confusion':counts}
    return best


def compare(rows,positive,negative):
    selected=[r for r in rows if r['status']=='observed' and r['group'] in (positive,*negative)]
    groups=(positive,*negative); projects={g:list(dict.fromkeys(r['project'] for r in selected if r['group']==g)) for g in groups}
    if any(len(projects[g])<2 for g in groups):
        return {'status':'insufficient_projects','projects':projects}
    train=[r for r in selected if r['project']==projects[r['group']][0]]
    test=[r for r in selected if r['project'] in projects[r['group']][1:]]
    rule=fit_rule(train,positive)
    if not rule: return {'status':'insufficient_classes'}
    counts=confusion(test,positive,rule['feature'],rule['threshold'],rule['positive_when']=='greater')
    rule.update(test_confusion=counts,test_balanced_accuracy=balanced(counts),test_rates=rates(counts))
    return {'status':'exploratory','positive':positive,'negative':list(negative),'projects':projects,
            'train_samples':len(train),'test_samples':len(test),'rule':rule}


def analyze(rows):
    summaries=[]
    for group in sorted({r['group'] for r in rows}):
        for load in sorted({r['load'] for r in rows if r['group']==group}):
            part=[r for r in rows if r['group']==group and r['load']==load]
            known=[r for r in part if r['status']=='observed']
            values={f:{'median':statistics.median(r['features'][f] for r in known),
                       'min':min(r['features'][f] for r in known),
                       'max':max(r['features'][f] for r in known)} for f in FEATURES} if known else {}
            summaries.append({'group':group,'load':load,'samples':len(part),'known':len(known),'features':values})
    return {'schema':'rogue-packet-dataset-analysis-v1','samples':rows,'summaries':summaries,
            'comparisons':{name:compare(rows,p,n) for name,(p,n) in COMPARISONS.items()},
            'limitations':['project holdout only; same images, implementations and host',
             'different routes and cold versus warm tunnel states confound protocol comparisons',
             'very small exploratory sample; no population estimates or universal censorship claims',
             'userspace timing and segmentation offload affect packet features',
             'UDP echo and QUIC stream framing differ from HTTP workloads']}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--xray',type=Path,action='append',required=True)
    p.add_argument('--rogue',type=Path,required=True); p.add_argument('--awg',type=Path,required=True)
    p.add_argument('--controls',type=Path,required=True); p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    if args.output.exists(): raise ValueError('output exists')
    rows=load_xray(args.xray)+load_manifest(args.rogue,'rogue')+load_manifest(args.awg,'awg')+load_manifest(args.controls,'controls')
    result=analyze(rows)
    result['analysis_source_sha256']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    result['scenario_sha256']=scenarios.SHA256
    with args.output.open('x') as stream: json.dump(result,stream,ensure_ascii=False,indent=2,allow_nan=False)
    print(json.dumps({'samples':len(rows),'comparisons':result['comparisons']},ensure_ascii=False))


if __name__=='__main__': main()
