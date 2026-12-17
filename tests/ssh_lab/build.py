"""Build disposable test binaries using Go's source overlay. No installation."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
repo = here.parents[1]
staging = repo / 'dist' / 'ssh-trial'
staging.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, GOPROXY='off', CGO_ENABLED='0', GOARCH='amd64', GOWORK='off',
           GOCACHE=str(staging / 'cache'))


def build(which, module, platform, name):
    with tempfile.TemporaryDirectory(dir=staging) as tmp:
        tmp = Path(tmp)
        replacements = {str(module / f'trial_{platform}_test.go'): str(here / (which + '.go.in'))}
        if which == 'gateway':
            src = module / 'http_linux.go'
            code = src.read_text('utf-8')
            assert code.count('clearFlows(') == 2 and code.count('openTun(') == 1
            transfer = 'bridgeTCP(ctx, s.ctx, w, r.Body,'
            assert code.count(transfer) == 1
            code = code.replace(transfer, 'w = access.Pace(w, r, labLimit(dst))\n\t' + transfer)
            alt = tmp / src.name
            alt.write_text(code.replace('clearFlows(', 'labClear(').replace('openTun(', 'labTun('), encoding='utf-8')
            replacements[str(src)] = str(alt)
        else:
            src = module / 'transport.go'
            code = src.read_text('utf-8')
            marker = 'return ssh.NewClient(conn, chans, reqs), nil'
            assert code.count(marker) == 1
            alt = tmp / src.name
            handshake = 'conn, chans, reqs, err := ssh.NewClientConn(raw,'
            assert code.count(handshake) == 1
            code = code.replace(handshake, handshake.replace('(raw,', '(labMeter(outer, raw),'))
            alt.write_text(code.replace(marker, 'labSSH(outer, raw)\n\t' + marker), encoding='utf-8')
            replacements[str(src)] = str(alt)
        overlay = tmp / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': replacements}), encoding='utf-8')
        out = staging / name
        subprocess.run(['go', 'test', '-overlay', str(overlay), '-mod=readonly', '-trimpath',
                        '-buildvcs=false', '-ldflags=-s -w', '-c', '-o', str(out), '.'],
                       cwd=module, env=dict(env, GOOS=platform), check=True)
        if platform == 'linux':
            (staging / 'gateway.gz').write_bytes(gzip.compress(out.read_bytes(), compresslevel=5, mtime=0))
        print('Built', name, out.stat().st_size)


if __name__ == '__main__':
    if sys.argv[1:] != ['client']:
        build('gateway', repo / 'server/go', 'linux', 'gateway')
    if sys.argv[1:] != ['gateway']:
        build('client', repo / 'client/sshtransport', 'windows', 'trial.exe')
