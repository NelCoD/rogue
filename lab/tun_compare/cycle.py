"""Managed Rogue TUN tests. Use --plan to print a schedule without starting the lab."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import BadZipFile

import cycle_store as store
from cycle_plan import DURATIONS, check_peers, check_report, peer_key, plan, sources, summarize
from compare import COMMON
from duplex import detail
from report_store import read_bytes, read_report
import run

IMAGES = {'pki':'rogue-win-pki:c64665a', 'awg':'rogue-awg-lab:3.1.20261116',
          'xray':'rogue-xray-lab:26.11.9'}
REFERENCE = run.ROOT / 'research/tun-flow-20261206'


def environment(args):
    run.local_docker()
    info = json.loads(run.cmd(['docker','info','--format','{{json .}}']))
    runtime = ' '.join(info[k] for k in ('ServerVersion','KernelVersion','Architecture'))
    hardware = [info[k] for k in ('ID','NCPU','MemTotal','OSType','OperatingSystem')]
    if not all(hardware):
        raise ValueError('incomplete Docker machine identity')
    machine = store.digest(json.dumps(hardware).encode())
    lab = sources(run.ROOT)
    if args.stage=='confirm' and sources(args.baseline_root)!=lab:
        raise ValueError('baseline and candidate need identical lab code')

    def resolve(tag):
        image = run.cmd(['docker','image','inspect','--format','{{.Id}}',tag])
        if not re.fullmatch('sha256:[0-9a-f]{64}',image):
            raise ValueError('unexpected local image ID')
        return image

    common = {k:resolve(tag) for k,tag in IMAGES.items()}
    gateways = {'rogue':args.gateway}
    if args.stage=='full':
        gateways['peers']=args.peer_base
    if args.stage=='confirm':
        gateways={'before':args.baseline_gateway,'after':args.gateway}
    images = {arm:dict(common,gateway=resolve(tag)) for arm,tag in gateways.items()}
    return dict(docker=runtime,machine=machine,sources=lab,images=images)


def cached_peers(root, jobs, env):
    """Use one validated, complete set. Preserve original provenance through rotations."""
    for meta,_ in store.inventory(root):
        if meta['stage']!='full' or meta['status']!='pass' or meta.get('peer_key')!=peer_key(env):
            continue
        try:
            raw = {j.name:read_bytes(root/meta['id']/j.name) for j in jobs if j.arm=='peers'}
            check_peers(jobs,{k:json.loads(v) for k,v in raw.items()},env)
            origin = meta['peer_origin']
            if not store.ID.fullmatch(origin):
                raise ValueError('invalid peer origin')
            return origin, raw
        except (OSError, ValueError, KeyError, TypeError, IndexError, ArithmeticError) as error:
            print('Incompatible peer results',meta['id'],type(error).__name__,file=sys.stderr)
    return None, {}


def historical_context(root, jobs, env):
    """Short tests may display longer peer runs, never merge them with their own rows."""
    images = env['images']['after' if 'after' in env['images'] else 'rogue']
    profiles = sorted({j.profile for j in jobs})
    candidates = [(root/m['id'],m.get('peer_origin')) for m,_ in store.inventory(root)
                  if m['stage']=='full' and m['status']=='pass'
                  and m.get('environment',{}).get('machine')==env['machine']]
    candidates.append((REFERENCE,REFERENCE.name))
    for folder,origin in candidates:
        try:
            rows = []
            for profile in profiles:
                report = read_report(folder/('peers-'+profile+'.json'))
                if (report['group']!='peers' or report['network_profile']!=profile
                        or not report['duplex'] or report['observe'] or report['docker']!=env['docker']
                        or report['seconds']!=DURATIONS[profile] or report['shape_before']!=(profile!='clean')
                        or any(report['images'][k]!=images[k] for k in IMAGES)
                        or any(report['sources'][k]!=env['sources'][k] for k in COMMON)):
                    break
                for r,p in zip(detail(report),report['projects'],strict=True):
                    rows.append(dict(profile=profile,seed=report['seed'],transport=r['transport'],
                                     seconds=r['seconds'],download=r['download'],upload=r['upload'],
                                     utc=p['sessions'][0]['utc']))
            else:
                return dict(origin=origin,rows=rows)
        except (BadZipFile,OSError,ValueError,KeyError,TypeError,IndexError,ArithmeticError):
            continue
    return None


def run_job(command, work):
    result = subprocess.run(command,cwd=work,text=True,errors='replace',
                            stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    if result.returncode:
        # Do not persist raw command traces, credentials or temporary paths.
        last = (result.stderr.strip().splitlines() or ['child exited '+str(result.returncode)])[-1]
        raise RuntimeError(last[:350])


def run_cycle(args, root, jobs):
    env = environment(args)
    identity = store.new_id()
    origin, raw = None, {}
    if args.stage=='full' and args.peers!='fresh':
        origin, raw = cached_peers(root,jobs,env)
        if not origin and args.peers=='require':
            raise ValueError('no compatible peer measurements, no workloads started')
    meta = dict(id=identity,stage=args.stage,profile=args.profile,seed=args.seed,
                status='failed',issue=None,environment=env)
    if args.stage=='full':
        meta.update(peer_origin=origin or identity,peer_key=peer_key(env))
    print(identity,'new load',sum(j.load for j in jobs if j.name not in raw),'s',
          'reusing peers from '+origin if origin else '',flush=True)
    step = 'start'
    try:
        reports = {}
        with tempfile.TemporaryDirectory(prefix='rogue-cycle-') as temp:
            for job in jobs:
                step = job.name
                if step not in raw:
                    output = Path(temp)/step
                    work = args.baseline_root if job.arm=='before' else run.ROOT
                    command = job.command(work/'lab/tun_compare/run.py',env['images'][job.arm],output)
                    print('Measuring',step,flush=True)
                    try:
                        run_job(command,work)
                    finally:
                        if output.is_file() and output.stat().st_size:
                            raw[step]=output.read_bytes()
                report = json.loads(raw[step])
                check_report(job,report,env)
                reports[step]=report
        step = 'audit'
        if environment(args)!=env:
            raise ValueError('lab changed during the run')
        meta.update(summarize(args.stage,jobs,reports,env))
        if args.stage!='full':
            meta['history']=historical_context(root,jobs,env)
        meta['status']='pass'
    except (Exception,KeyboardInterrupt) as error:
        # Group repeated failures at the same step. A user issue ID overrides this key.
        reason = re.sub(r'\b[0-9a-f]{12,}\b','<id>',str(error))
        token = store.digest((args.stage+step+type(error).__name__+reason).encode())[:16]
        meta.update(status='failed',issue=args.issue or 'auto-'+token,
                    failed_step=step,error=type(error).__name__)
        print('Open issue',meta['issue'],'at',step,file=sys.stderr)
        raise
    finally:
        meta['finished']=datetime.now(timezone.utc).isoformat()
        store.seal(root,meta,raw)
        removed = store.cleanup(root,apply=True)
        if removed:
            print('Removed',*removed)
    display(meta)


def display(meta):
    print(meta['id'], meta['stage'], meta['status'], meta.get('issue') or '')
    if meta['status']=='failed':
        print(meta['failed_step'],meta['error'])
        return
    print('source  arm     transport       profile seed    down/up (Mb/s)  max gaps (ms)    UDP missed   measured (UTC)')
    for row in meta['rows']:
        cached = row['arm']=='peers' and meta['peer_origin']!=meta['id']
        print(f"{'cache' if cached else 'run':7} {row['arm']:7} {row['transport']:15} "
              f"{row['profile']:6} {row['seed']:8} {row['download']:7.2f} {row['upload']:7.2f} "
              f"{row['download_gap_ms']:7.1f}/{row['upload_block_gap_ms']:7.1f} "
              f"{row['udp_missed']:5}/{row['udp_sent']:<5} {row['utc']}")
    if 'peer_origin' in meta:
        print('Original peer cycle',meta['peer_origin'])
    if 'median_paired_delta' in meta:
        print('Median after - before', {k:round(v,3) for k,v in meta['median_paired_delta'].items()})
    if meta.get('history'):
        print('Historical peers only, excluded from comparisons:',meta['history']['origin'])
        for row in meta['history']['rows']:
            print(f"{row['transport']:15} {row['profile']:6} {row['seconds']}s seed {row['seed']} "
                  f"{row['download']:.2f}/{row['upload']:.2f} Mb/s {row['utc']}")


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='stage', required=True)
    sub.add_parser('unit', help='offline tests and archived measurements')
    sub.add_parser('list')
    for name in ('pin','show'):
        sub.add_parser(name).add_argument('id')
    sub.add_parser('cleanup').add_argument('--apply',action='store_true',help='delete, default is preview')
    sub.add_parser('resolve', help='remove the saved example of a closed issue').add_argument('issue')
    for stage in ('quick','confirm','full'):
        q = sub.add_parser(stage)
        q.set_defaults(profile=None)
        q.add_argument('--plan',action='store_true',help='print jobs only, no Docker or file writes')
        q.add_argument('--gateway',default='rogue-gateway-dev:go-lab')
        q.add_argument('--seed',type=int,default=20261206)
        q.add_argument('--issue',help='stable key to group failures of this run')
        if stage=='confirm':
            q.add_argument('--profile',choices=DURATIONS,required=True)
            q.add_argument('--baseline-root',type=Path,help='trusted checkout containing the previous client and server')
            q.add_argument('--baseline-gateway',help='local Go image built from the baseline checkout')
        if stage=='full':
            q.add_argument('--peer-base',default='rogue-gateway-dev:current')
            q.add_argument('--peers',choices=('auto','require','fresh'),default='auto')
    a = p.parse_args(argv)
    if getattr(a,'issue',None) is not None and not store.ISSUE.fullmatch(a.issue):
        p.error('use a short issue ID containing letters, digits, dot, _ or -')
    if a.stage=='confirm' and not a.plan:
        if not a.baseline_root or not a.baseline_gateway:
            p.error('confirm requires --baseline-root and --baseline-gateway')
        a.baseline_root = a.baseline_root.resolve(strict=True)
        if a.baseline_root==run.ROOT:
            p.error('provide a separate checkout for the baseline')
    return a


def main(argv=None):
    args = parse(argv)
    stage = args.stage
    if stage=='unit':
        return subprocess.call([sys.executable,'-m','unittest','discover','-s',str(run.HERE),'-q'],cwd=run.ROOT)
    root = store.ROOT
    if stage in ('quick','confirm','full'):
        jobs = plan(stage,args.seed,args.profile)
        if args.plan:
            for job in jobs:
                print(job.name,job.profile,job.seconds,'s',job.seed,job.load,'s total')
            if stage!='full' or args.peers!='require':
                print('Fresh load',sum(j.load for j in jobs),'s')
            else:
                print('No match: stop before starting workloads')
            if stage=='full' and args.peers!='fresh':
                print('With matching cache',sum(j.load for j in jobs if j.arm!='peers'),'s')
            return
        with store.exclusive(root):
            run_cycle(args,root,jobs)
        return
    if stage=='list':
        for meta,pinned in store.inventory(root):
            print(meta['id'],meta['stage'],meta['profile'] or '-',meta['status'],
                  meta['issue'] or '-', 'PIN' if pinned else '')
        return
    with store.exclusive(root):
        if stage in ('show','pin'):
            if not store.ID.fullmatch(args.id):
                raise ValueError('invalid cycle ID')
            folder = root/args.id
            meta = store.inspect(folder)
            if stage=='pin':
                (folder/'PIN').touch(exist_ok=True)
                print('Pinned',args.id)
            else:
                display(meta)
        else:
            apply = stage=='resolve' or args.apply
            victims = store.cleanup(root,apply=apply,resolve=getattr(args,'issue',None))
            print('Removed' if apply else 'Would remove',len(victims),*victims)


if __name__=='__main__':
    raise SystemExit(main())
