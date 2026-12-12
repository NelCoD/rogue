"""Collect or replay the fixed, project-held-out application controls."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from report_store import read_report
from run import ROOT, HERE, validate
from scenarios import schedule
from traffic_detection import endpoints

PLAN = {'rpc':73211, 'sync':73212, 'browse':73213, 'voice':73214,
        'game':73215, 'video':73216, 'idle':73217, 'rpc-repeat':73218}
FROZEN = ('lab/traffic_detection/endpoints.py','lab/traffic_detection/classify.py',
          'lab/traffic_detection/prefixes.py','lab/traffic_detection/references.json',
          'lab/traffic_detection/runtime.py','lab/aligned/observer.py','lab/aligned/capture.py',
          'lab/tun_compare/httpsprobe/scenario/main.go','lab/tun_compare/scenarios.py',
          'lab/tun_compare/signatures.py','lab/tun_compare/run.py')
# The 2026-12-07 reports predate the relocation of the Go core and Linux
# fixture. Pin both revisions of the runner. No other source or runner
# revision may substitute for the one recorded in the original plan.
RUNNER_RELOCATION = (
    'ff554898ccb711efa08a656c61ad1a7dea93b8ce5e4b2d7bdfbe397069a68389',
    'd70c971b6622e702bc190722dfb781a0b4fd0b0d841aacd5c8ccf2ed1c504984',
)
VERDICTS = ('high_tunnel_evidence','review','inconclusive')


def manifest():
    return dict(schema='rogue-application-plan-v1', rules=['v1','v2'],
                cases={k:dict(seed=s,profile=k.split('-')[0],steps=schedule(k.split('-')[0],s))
                       for k,s in PLAN.items()},
                sources={k:hashlib.sha256((ROOT/k).read_bytes()).hexdigest() for k in FROZEN})


def save(path, data):
    with path.open('x',encoding='utf-8') as f:
        json.dump(data,f,indent=2,allow_nan=False)
        f.write('\n')


def collect(folder, gateway):
    folder.mkdir(parents=True,exist_ok=False)
    frozen=manifest()
    save(folder/'plan.json',frozen)
    for case,trial in frozen['cases'].items():
        if manifest()!=frozen:
            raise ValueError('observer or workload changed during collection')
        print('Measuring',case,flush=True)
        subprocess.run([sys.executable,str(HERE/'run.py'),'--only','rogue_split','--network','clean',
                        '--seconds','2','--scenario',trial['profile'],'--seed',str(trial['seed']),
                        '--gateway',gateway,'--output',str(folder/(case+'.json'))],check=True)


def evaluate(folder):
    frozen=read_report(folder/'plan.json')
    expected=manifest()
    if set(frozen['sources'])!=set(FROZEN) or dict(frozen,sources=expected['sources'])!=expected:
        raise ValueError('holdout plan changed')
    # On Windows Git can change line endings on checkout. Keep comparing the
    # original raw digests between all reports, even on a relocated checkout.
    for key,recorded in frozen['sources'].items():
        if expected['sources'][key]!=recorded:
            lf=(ROOT/key).read_bytes().replace(b'\r\n',b'\n')
            digest=hashlib.sha256(lf).hexdigest()
            if key=='lab/tun_compare/run.py' and (recorded,digest)==RUNNER_RELOCATION:
                continue
            if recorded not in (digest,
                                hashlib.sha256(lf.replace(b'\n',b'\r\n')).hexdigest()):
                raise ValueError('holdout source digest changed: '+key)
    seen=set()
    builds=None
    counts={r:{k:Counter() for k in ('rogue','https')} for r in frozen['rules']}
    cases={}
    for label,trial in frozen['cases'].items():
        data=read_report(folder/(label+'.json'))
        if (data['status']!='pass' or data['scenario']!=trial['profile'] or data['seed']!=trial['seed']
                or data.get('endpoint_rules')!='v2'
                or any(data['sources'].get(k)!=v for k,v in frozen['sources'].items())):
            raise ValueError('wrong application, observer or trial')
        validate(data)
        block,=data['projects']
        current={k:data[k] for k in ('docker','images','go','binary_sha256','go_gateway','scenario_binary','sources')}
        if builds is not None and current!=builds:
            raise ValueError('changed builds across projects')
        builds=current
        for value in (block['project'],data['certificate_sha256'],block['observation']['app']['schedule'],
                      *(o['sha256'] for o in [block['observation'],*block['https'].values()])):
            if value in seen:
                raise ValueError('reused project, credential, schedule or sensor')
            seen.add(value)
        cases[label]={}
        for rev in frozen['rules']:
            for role,decision in endpoints.tun_block(block,rules=rev).items():
                truth='rogue' if role=='observation' else 'https'
                if decision['action']!='observe_only' or decision['verdict'] not in VERDICTS:
                    raise ValueError('unexpected observer outcome')
                counts[rev][truth][decision['verdict']]+=1
                cases[label].setdefault(role,{})[rev]=dict(verdict=decision['verdict'],reason=decision['reason'])
    return dict(schema='rogue-application-validation-v1',projects=len(cases),counts=counts,cases=cases)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder',type=Path)
    p.add_argument('--collect',metavar='LOCAL_GATEWAY_IMAGE',help='opt in to Docker, requires a new directory')
    p.add_argument('--output',type=Path)
    args=p.parse_args()
    if args.collect:
        collect(args.folder,args.collect)
    result=evaluate(args.folder)
    if args.output:
        save(args.output,result)
        result.pop('cases')
    print(json.dumps(result,indent=2))
