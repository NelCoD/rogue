"""Compare two protocol.go revisions against one local gateway and HTTPS controls."""
import argparse
from collections import Counter
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import random
import secrets
import shutil
from statistics import median
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CLIENT = ROOT / 'client/windows'
sys.path[:0] = [str(ROOT/'lab'), str(CLIENT/'acceptance')]
from aligned import capture
from desktop_fixture import credentials
from traffic_detection import path_probe, runtime
from vps_server import run as vps
from xray_compare.profiles import attach_flows

NETWORK = ipaddress.IPv4Network('10.230.246.0/24')
WRAPPER = """import json, os, subprocess, sys, time
sys.path.insert(0, '/')
import fixture
with fixture.test_tun(os.environ['ECHO'], os.environ['TRAP']) as fd:
    if fd != 3:
        raise RuntimeError('unexpected TUN descriptor')
    start = time.monotonic_ns()
    result = subprocess.run([sys.argv[1], '-test.run=^TestGatewayLinux$', '-test.v'],
                            pass_fds=(fd,), stdout=subprocess.PIPE, text=True)
    end = time.monotonic_ns()
    if result.returncode:
        raise RuntimeError(result.stdout)
    values = {}
    for line in result.stdout.splitlines():
        fields = line.split()
        if line.startswith('echo_ns '):
            values[fields[1]+'_'+fields[2]] = int(fields[3])
        elif line.startswith('admission_ns '):
            values['admission'] = int(fields[1])
    print(json.dumps(dict(start_ns=start, end_ns=end, times_ns=values)))
"""
KEYS = {'admission', 'tcp4_24', 'tcp4_262144', 'udp4_1', 'udp4_1200', 'udp4_4000'}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(root, baseline, image):
    source = CLIENT/'protocol.go'
    old = root/'original.go'
    old.write_bytes(baseline.read_bytes())
    if old.read_text() == source.read_text():
        raise ValueError('identical client versions')
    overlay = root/'overlay.json'
    overlay.write_text(json.dumps({'Replace': {str(source): str(old)}}))
    arch = vps.command(['docker', 'image', 'inspect', '--format', '{{.Architecture}}', image])
    env = dict(os.environ, GOOS='linux', GOARCH=arch, CGO_ENABLED='0', GOWORK='off')
    for name in ('before', 'after', 'echo-check'):
        cmd = ['go', 'build'] if name == 'echo-check' else ['go', 'test', '-c']
        if name == 'before':
            cmd += ['-overlay', str(overlay)]
        vps.command([*cmd, '-mod=readonly', '-trimpath', '-buildvcs=false', '-o', str(root/name),
                     './cmd/echo-check' if name == 'echo-check' else '.'], cwd=CLIENT, env=env, timeout=180)
    return {'protocol_sha256': {'before': sha(old), 'after': sha(source)},
            'binaries_sha256': {k: sha(root/k) for k in ('before', 'after', 'echo-check')},
            'go': vps.command(['go', 'version'], cwd=CLIENT, env=env)}


def plan(seed):
    order = [['before', 'after'], ['after', 'before']] * 2
    random.Random(seed).shuffle(order)
    return [(i, arm) for i, pair in enumerate(order, 1) for arm in pair]


def collect(root, work, deployment, peer, report):
    image, project = report['image'], report['project']
    doc, addr = vps.topology(image, image, deployment, peer, NETWORK)
    services = doc['services']
    gateway_env = services['gateway']['environment']
    if 'ROGUE_ADMISSION_PADDING' in gateway_env:
        gateway_env['ROGUE_ADMISSION_PADDING'] = '1' if report['admission_padding'] else '0'
    elif report['admission_padding']:
        raise ValueError('admission padding requires the archived experiment patch and its matching image')
    web = services.pop('trap')
    services['web'] = web
    web['command'] = ['/path_probe.py', 'serve']
    web['volumes'] = [f'{work/"web-cert"}:/cert:ro']
    probe = services['probe']
    probe['environment'].update(ECHO=addr['resource'], TRAP=addr['trap'], ROGUE_TEST_CASE='traffic',
                                ROGUE_TIMED_ECHO='1')
    for name in ('before', 'after', 'echo-check'):
        probe['volumes'].append(f'{root/name}:/{name}:ro')
    for service in (probe, web):
        service['volumes'].append(f'{Path(path_probe.__file__)}:/path_probe.py:ro')
    server_name = addr['gateway'] if report['ip_san'] else 'rogue-server'
    (peer/'traffic.json').write_text(json.dumps(dict(endpoint=addr['gateway'], server_name=server_name,
        test_subnet=addr['resource']+'/32', dns=addr['resource'], certificate='peer.crt', key='peer.key', ca='ca.crt')))
    config = work/'compose.json'
    config.write_text(json.dumps(doc))
    compose = ['docker', 'compose', '-p', project, '-f', str(config)]
    def probe_run(*args):
        return json.loads(vps.command([*compose, 'exec', '-T', 'probe', 'python3', *args], timeout=45))
    def observe(role, address, workload):
        name = capture.start(vps.command, compose, work, os.environ, project, image, role,
                             address, addr['probe'], 4433, 'tcp')
        try:
            rows = workload()
        finally:
            data = capture.stop(vps.command, name)
        return rows, data
    def sessions():
        return [dict(probe_run('-c', WRAPPER, '/'+arm), pair=pair, arm=arm)
                for pair, arm in plan(report['seed'])]
    try:
        vps.command([*compose, 'up', '-d', '--pull', 'never', '--no-build'], timeout=90)
        for role, ready in [('gateway', 'listening'), ('resource', 'echo listening'), ('web', 'https ready')]:
            vps.wait_for(lambda: ready in vps.command([*compose, 'logs', '--no-log-prefix', '--no-color', role]).splitlines())
        for source in ('gateway.py', 'record-padding.cnf'):
            digest = vps.command([*compose, 'exec', '-T', 'gateway', 'sha256sum', '/opt/rogue/'+source]).split()[0]
            if sha(ROOT/'server'/source) != digest:
                raise ValueError('gateway image mismatch: '+source)
        web_rows, https = observe('web', addr['trap'], lambda: probe_run('/path_probe.py', addr['trap']))
        report['https'] = web_rows
        report['sessions'], tun = observe('gateway', addr['gateway'], sessions)
        return {'https': https, 'sessions': tun}
    finally:
        vps.command([*compose, 'down', '--remove-orphans', '--timeout', '2'], timeout=60)
        for kind in ('container', 'network', 'volume'):
            if vps.command(['docker', kind, 'ls', '-aq' if kind=='container' else '-q',
                            '--filter', 'label=com.docker.compose.project='+project]):
                raise RuntimeError('retained '+kind)
        report['cleanup_ok'] = True


def verify(report, captures):
    if (report.get('schema') != 'rogue-client-ab-v1' or report.get('cleanup_ok') is not True
            or set(captures) != {'https', 'sessions'}):
        raise ValueError('incomplete project')
    path_probe.check(report['https'])
    rows = report['sessions']
    if [(r['pair'], r['arm']) for r in rows] != plan(report['seed']):
        raise ValueError('incorrect pair order')
    if any(set(r['times_ns']) != KEYS or any(type(t) is not int or t <= 0 for t in r['times_ns'].values())
           for r in rows):
        raise ValueError('missing or invalid echo measurement')
    if any(sum(r['times_ns'].values()) > r['end_ns'] - r['start_ns'] for r in rows):
        raise ValueError('echo measurements exceed session time')
    for key, data in captures.items():
        end = 0
        for row in report[key]:
            if not end <= row['start_ns'] < row['end_ns']:
                raise ValueError('overlapping or invalid workload intervals')
            end = row['end_ns']
        if (not data['run_id'].startswith(report['project']+'-aligned-') or len(data['flows']) != len(report[key])
                or data['kernel']['drops'] != 0 or data['excluded_by_limits'] or data['unparseable']):
            raise ValueError('wrong project or flow count')
        decisions = data['vpn_detection']
        if runtime.annotate(data)['vpn_detection'] != decisions:
            raise ValueError('classification replay mismatch')
        attach_flows(report[key], data)
        if any(not row['wire']['teardown_seen'] for row in report[key]):
            raise ValueError('missing connection teardown')


def replay(path):
    report = json.loads(path.read_bytes())
    archive = path.with_suffix('.packets.json.gz')
    if report['status'] != 'pass' or sha(archive) != report['capture_sha256']:
        raise ValueError('failed project or archive hash mismatch')
    previous = json.dumps(report, sort_keys=True)
    verify(report, json.loads(gzip.decompress(archive.read_bytes())))
    if previous != json.dumps(report, sort_keys=True):
        raise ValueError('changed decisions or flow mapping')
    return report


def summarize(reports):
    if len({r['project'] for r in reports}) != len(reports) or any(
            r.get(k) != reports[0].get(k) for r in reports
            for k in ('image', 'pki_image', 'build', 'sources', 'ip_san', 'admission_padding')):
        raise ValueError('duplicate project or inconsistent inputs')
    rows = [row for r in reports for row in r['sessions']]
    web = [row for r in reports for row in r['https']]
    def stats(items):
        return {'n': len(items), 'verdicts': dict(Counter(i['wire']['verdict'] for i in items)),
                'median_ip_bytes': median(i['wire']['ip_bytes'] for i in items)}
    result = {'projects': len(reports), 'https_complete': stats([r for r in web if r['diagnosis']=='delivered']),
              'https_outcomes': dict(Counter(row['diagnosis'] for row in web))}
    for arm in ('before', 'after'):
        items = [r for r in rows if r['arm'] == arm]
        result[arm] = {**stats(items), 'median_ms': {k: median(r['times_ns'][k] for r in items)/1e6 for k in sorted(KEYS)}}
    pairs = [{row['arm']: row['times_ns'] for row in rows[i:i+2]} for i in range(0,len(rows),2)]
    result['paired'] = {k: {'median_after_minus_before_ms': median(p['after'][k]-p['before'][k] for p in pairs)/1e6,
                            'after_faster': sum(p['after'][k]<p['before'][k] for p in pairs)} for k in sorted(KEYS)}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image')
    parser.add_argument('--pki-image')
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--seed', type=int, default=20261206)
    parser.add_argument('--ip-san', action='store_true', help='verify gateway IP, without a DNS server name')
    parser.add_argument('--admission-padding', action='store_true', help='enable gateway admission padding')
    parser.add_argument('--replay', nargs='+', type=Path)
    args = parser.parse_args()
    if args.replay:
        print(json.dumps(summarize([replay(p) for p in args.replay]), indent=2))
        return
    if not all([args.image, args.pki_image, args.baseline, args.output_dir]):
        parser.error('need two local images, a baseline protocol.go and new output directory')
    vps.local_docker()
    image, pki = [vps.command(['docker','image','inspect','--format','{{.Id}}',s]) for s in (args.image,args.pki_image)]
    out = args.output_dir
    out.mkdir()
    paths = []
    with tempfile.TemporaryDirectory(prefix='rogue-client-ab-') as temp:
        root = Path(temp)
        build_info = build(root, args.baseline, image)
        sources = [Path(__file__), Path(path_probe.__file__), Path(capture.__file__), ROOT/'lab/aligned/observer.py',
                   ROOT/'lab/packet_capture.py', ROOT/'lab/traffic_detection/classify.py', ROOT/'server/gateway.py',
                   ROOT/'server/record-padding.cnf', CLIENT/'gateway_linux_test.go', CLIENT/'cmd/echo-check/main.go']
        for i in range(3):
            project = 'rogue-client-ab-'+secrets.token_hex(6)
            vps.ensure_project_unused(project)
            work = root/str(i)
            work.mkdir()
            path = out/f'project-{i+1}.json'
            report = {'schema': 'rogue-client-ab-v1', 'project': project, 'image': image, 'pki_image': pki,
                      'seed': args.seed+i, 'build': build_info, 'status': 'incomplete', 'cleanup_ok': False,
                      'ip_san': args.ip_san,
                      'admission_padding': args.admission_padding,
                      'sources': {p.relative_to(ROOT).as_posix():sha(p) for p in sources}}
            try:
                with credentials(work, ROOT/'server/provision.py', pki, vps.command) as (deploy, peer, change):
                    web = work/'web-cert'
                    web.mkdir()
                    for name in ('server.crt', 'server.key'):
                        shutil.copyfile(deploy/'runtime'/name, web/name)
                    if args.ip_san:
                        change('renew-server', str(NETWORK[2]))
                    data = collect(root, work, deploy, peer, report)
                archive = path.with_suffix('.packets.json.gz')
                archive.write_bytes(gzip.compress(json.dumps(data,separators=(',',':')).encode(),mtime=0))
                report['capture_sha256'] = sha(archive)
                verify(report, data)
                report['status'] = 'pass'
            finally:
                path.write_text(json.dumps(report, indent=2)+'\n')
            paths.append(path)
            print(path, flush=True)
    summary = summarize([replay(p) for p in paths])
    (out/'summary.json').write_text(json.dumps(summary, indent=2)+'\n')
    print(json.dumps(summary))


if __name__ == '__main__':
    main()
