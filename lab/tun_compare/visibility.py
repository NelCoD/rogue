"""Replay short, independently collected positive and negative controls."""
import argparse
import base64
from collections import Counter,defaultdict
import gzip
import json
from pathlib import Path
from statistics import median

from report_store import read_report, report_paths
from https_control import analyze


def contributions(raw, decision):
    """Weighted contributions to d(tunnel) - d(web) for the two nearest references."""
    from traffic_detection import classify
    from traffic_detection.explain import GROUPS
    from traffic_detection.runtime import published_references
    packets = [p for p in raw['packets'] if p['flow_id']==decision['flow_id']]
    profile = classify.profile(packets)
    nearest = {}
    for ref in published_references()[0]:
        if ref.transport!=decision['transport']:
            continue
        score, parts = classify.distance(profile, ref.profile)
        if ref.kind not in nearest or score<nearest[ref.kind][0]:
            nearest[ref.kind] = score,parts
    scores = {k:round(v[0],5) for k,v in nearest.items()}
    if scores!=decision['behavior']['distances']:
        raise ValueError('changed distances')
    result = {k:weight*(nearest['tunnel'][1][k]-nearest['web'][1][k]) for k,weight in GROUPS.items()}
    if abs(sum(result.values())-(nearest['tunnel'][0]-nearest['web'][0]))>1e-10:
        raise ValueError('inconsistent distance decomposition')
    return result


def evidence(reports):
    audited=analyze(reports)
    groups=defaultdict(lambda:defaultdict(list))
    components=defaultdict(list)
    for report in reports:
        mtu=report['https_mtu']
        for p in report['projects']:
            for label,obs in [(p['transport'],p['observation']),*p['https'].items()]:
                raw=json.loads(gzip.decompress(base64.b64decode(obs['metadata_gzip_base64'])))
                for flow,decision in zip(obs['flows'],raw['vpn_detection']['flows'],strict=True):
                    group='https' if label in p['https'] else ('main' if flow['phase']=='tcp' else 'udp')
                    if label.startswith('matched-') or label == 'parallel-mutual':
                        group=label
                    if group=='main' and decision['behavior'].get('distances'):
                        components[mtu].append(contributions(raw,decision))
                    groups[mtu][group].append((flow,decision['behavior'].get('distances',{})))
    result={}
    for mtu,classes in groups.items():
        reference=audited[mtu]['prefixes']['calibration'][0]['signed_ipv4_bytes']
        row={}
        for name,samples in classes.items():
            verdicts=Counter(f['verdict'] for f,_ in samples)
            patterns=[tuple(f['prefix']) for f,_ in samples if f['prefix']]
            independent=[dist['tunnel']-dist['web'] for _,dist in samples if 'tunnel' in dist and 'web' in dist]
            row[name]=dict(count=len(samples),verdicts=dict(verdicts),complete=len(patterns),
                unique=len(set(patterns)),first_three=sum(p[:3]==reference[:3] for p in patterns),
                exact=patterns.count(reference),median_distance_difference=median(independent) if independent else None)
        if components[mtu]:
            row['main']['median_components']={k:median(c[k] for c in components[mtu]) for k in components[mtu][0]}
        row['reference']=reference
        row['pairs']=audited[mtu]['pairs']
        result[mtu]=row
    return result


def series(folder):
    files=[folder] if folder.suffix == '.json' or folder.is_file() else report_paths(folder, 'https-*.json')
    if not files:
        raise ValueError('missing observations')
    reports=[read_report(p) for p in files]
    if len({r.get('http2') for r in reports})!=1:
        raise ValueError('mixed transport modes')
    if len({(r['https_mtu'],r['seed']) for r in reports})!=len(reports):
        raise ValueError('duplicate observation slot')
    return reports


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('folders',type=Path,nargs='+',help='directories or individual reports with the same MTU/seed coverage')
    args=p.parse_args()
    reference=None
    slots=None
    used=set()
    for folder in args.folders:
        reports=series(folder)
        if reference is None:
            reference=reports[0]
            slots={(r['https_mtu'],r['seed']) for r in reports}
        if slots!={(r['https_mtu'],r['seed']) for r in reports}:
            raise ValueError('unequal MTU and seed coverage')
        for r in reports:
            if any(reference[k]!=r[k] for k in ('docker','go','webprobe_sha256','seconds')):
                raise ValueError('control build, runtime or workload changed')
            for k in ('lab/traffic_detection/classify.py','lab/traffic_detection/references.json',
                      'lab/traffic_detection/prefixes.py','lab/tun_compare/signatures.py',
                      'lab/tun_compare/web_fixture.py',
                      'lab/tun_compare/httpsprobe/main.go','lab/aligned/observer.py'):
                if reference['sources'][k]!=r['sources'][k]:
                    raise ValueError('control stack, sensor or detector changed')
            if r['certificate_sha256'] in used:
                raise ValueError('certificate reused between runs')
            used.add(r['certificate_sha256'])
        print(folder)
        for mtu,row in sorted(evidence(reports).items()):
            print('MTU',mtu,'reference',row['reference'])
            for label in ('main','udp','https','matched-plain','matched-mutual','parallel-mutual'):
                if label not in row:
                    continue
                g=row[label]
                print(label,g['verdicts'],'first 3 / first 4 / complete (includes reference):',
                      g['first_three'],g['exact'],g['complete'],'median distance difference',
                      round(g['median_distance_difference'],4) if g['median_distance_difference'] is not None else '-')
                if 'median_components' in g:
                    print('median weighted differences', {k:round(v,5) for k,v in g['median_components'].items()})


if __name__=='__main__':
    main()
