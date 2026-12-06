"""Run six one-way controls and sample the server's outer TCP sockets read-only."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from run import cmd, local_docker

PLAN = (('tls', False), ('tls', True), ('ip', True), ('ip', False),
        ('h2', False), ('h2', True))


def sockets(project):
    if not re.fullmatch(r'rogue-tun-perf-[a-f0-9]{12}', project):
        raise ValueError('unexpected lab project')
    server = cmd(['docker','ps','-q','--filter','label=com.docker.compose.project='+project,
                  '--filter','label=com.docker.compose.service=server'])
    if not re.fullmatch(r'[a-f0-9]{12}', server):
        raise ValueError('expected exactly one live lab server')
    lines = cmd(['docker','exec',server,'ss','-Htinm','state','established','sport','=','4433'])
    return dict(utc=datetime.now(timezone.utc).isoformat(), server=server, ss=lines)


def run(args, mode, before):
    stem = 'one-'+mode+('-before' if before else '-after')
    file = args.out/(stem+'.json')
    log = args.out/(stem+'.sockets')
    if file.exists() or log.exists():
        raise FileExistsError(stem)
    command = [sys.executable, str(Path(__file__).with_name('run.py')), '--group', 'ab', '--only',
               'rogue_split', '--network', 'delay', '--seconds', '60', '--gateway', args.gateway,
               '--seed', str(args.seed), '--output', str(file)]
    if mode!='tls':
        command += ['--http2', 'streams' if mode=='h2' else 'ip']
    command.append('--shape-before' if before else '--shape-after')
    # Do not interrupt the child or its Compose cleanup on a sampling failure.
    print(stem,flush=True)
    with subprocess.Popen(command) as child:
        project = None
        while child.poll() is None:
            if file.exists() and file.stat().st_size:
                reports = json.loads(file.read_bytes())['projects']
                if reports:
                    project = reports[0]['project']
                    break
            time.sleep(.5)
        if project:
            with log.open('x', encoding='utf-8') as fp:
                for wait in (18, 18, 18):
                    try:
                        child.wait(timeout=wait)
                        break
                    except subprocess.TimeoutExpired:
                        pass
                    try:
                        sample = sockets(project)
                    except (RuntimeError, ValueError, subprocess.SubprocessError) as err:
                        sample = dict(error=str(err))
                    print(json.dumps(dict(project=project,**sample)),file=fp,flush=True)
    if child.returncode:
        raise SystemExit(child.returncode)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--gateway', required=True)
    parser.add_argument('--seed', type=int, default=20261206)
    parser.add_argument('--resume', action='store_true', help='skip existing completed controls')
    parser.add_argument('--repeat-tls', action='store_true', help='repeat only the TLS pair in reverse order')
    args = parser.parse_args()
    local_docker()
    for mode, before in (PLAN[1::-1] if args.repeat_tls else PLAN):
        path = args.out/('one-'+mode+('-before' if before else '-after')+'.json')
        if args.resume and path.is_file() and json.loads(path.read_bytes())['status']=='pass':
            continue
        run(args, mode, before)
