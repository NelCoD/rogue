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


def substitute(code, marker, replacement, expected=1):
    # Refuse a stale overlay even when Python runs with -O.
    if code.count(marker) != expected:
        raise ValueError(f'expected {expected} occurrences of {marker!r} in the lab source')
    return code.replace(marker, replacement)


def gateway_overlay(code):
    code = substitute(code, 'clearFlows(', 'labClear(', expected=2)
    code = substitute(code, 'openTun(', 'labTun(')
    # Keep the production response-only limiter and vary just its bucket.
    return substitute(code, 'access.PaceDownload(w, r, g.download)',
                      'access.PaceDownload(w, r, labLimit(dst))')


def build(which, module, platform, name):
    staging.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOPROXY='off', CGO_ENABLED='0', GOARCH='amd64', GOWORK='off',
               GOCACHE=str(staging / 'cache'), GOOS=platform)
    with tempfile.TemporaryDirectory(dir=staging) as tmp:
        tmp = Path(tmp)
        replacements = {str(module / f'trial_{platform}_test.go'): str(here / (which + '.go.in'))}
        if which == 'gateway':
            src = module / 'http_linux.go'
            code = gateway_overlay(src.read_text('utf-8'))
        else:
            src = module / 'transport.go'
            code = src.read_text('utf-8')
            marker = 'return ssh.NewClient(conn, chans, reqs), nil'
            handshake = 'conn, chans, reqs, err := ssh.NewClientConn(raw,'
            code = substitute(code, handshake, handshake.replace('(raw,', '(labMeter(outer, raw),'))
            code = substitute(code, marker, 'labSSH(outer, raw)\n\t' + marker)
        alt = tmp / src.name
        alt.write_text(code, encoding='utf-8')
        replacements[str(src)] = str(alt)
        overlay = tmp / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': replacements}), encoding='utf-8')
        out = staging / name
        subprocess.run(['go', 'test', '-overlay', str(overlay), '-mod=readonly', '-trimpath',
                        '-buildvcs=false', '-ldflags=-s -w', '-c', '-o', str(out), '.'],
                       cwd=module, env=env, check=True)
        if platform == 'linux':
            (staging / 'gateway.gz').write_bytes(gzip.compress(out.read_bytes(), compresslevel=5, mtime=0))
        print('Built', name, out.stat().st_size)


if __name__ == '__main__':
    if sys.argv[1:] != ['client']:
        build('gateway', repo / 'server/go', 'linux', 'gateway')
    if sys.argv[1:] != ['gateway']:
        build('client', repo / 'client/sshtransport', 'windows', 'trial.exe')
