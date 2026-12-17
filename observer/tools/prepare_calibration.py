"""Reproduce the *lab only* benchmark from the pinned local Git objects.

Run from the repo root. No extraction to disk and no execution of archived code.
"""
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from traffic_detection.classify import WINDOW

COMMIT = '47350fe5b289ef694041a66b0dea766133b6b28d'
ARCHIVES = {
    'observer-validation-20261207': '7160960e3138ac1edcf28257b4e9e07eace1aca6268d9add2b6e24a09a4324e7',
    'real-apps-20261207': '1e95cf3535716c7671973d6528df03beba51e288097eaaf21c36103a58870b6b',
    'recheck-20261212': '638ece98bd9c3a3b141d71be5d1abe474e6eb72d1c2762ae12718bd10e664ed3',
}
SCENARIOS = ('browse', 'game', 'idle', 'rpc-repeat', 'rpc', 'sync', 'video', 'voice')


def project_files(name):
    if name != 'real-apps-20261207':
        for scenario in SCENARIOS:
            yield 'holdout/' + scenario + '.json', 'train' if name.endswith('07') else 'repeat'
    if name != 'observer-validation-20261207':
        for n in (8, 64, 110):
            yield ('' if name.endswith('07') else 'apps/') + f'curl-{n}.json', 'apps'
        if name.endswith('07'):
            yield 'pip.json', 'apps'


def reduce_capture(src):
    data = base64.b64decode(src['metadata_gzip_base64'], validate=True)
    raw = gzip.decompress(data)
    if src['sha256'] not in (hashlib.sha256(raw).hexdigest(), hashlib.sha256(data).hexdigest()):
        raise ValueError('capture digest')
    peer = json.loads(raw)
    if (peer['schema'] != 'rogue-aligned-packet-v1' or peer['quality'] != 'no_known_capture_loss'
            or peer['observation_point'] != 'observer_front_interface' or peer['kernel']['drops']
            or peer['unparseable'] or peer['excluded_by_limits'] or not peer['drain_complete']
            or peer['observed_interface_offloads'] != dict(gro=False, gso=False, tso=False)):
        raise ValueError('incompatible capture')
    flows = {f['flow_id']: [] for f in peer['flows'] if f['transport'] == 'tcp'}
    for p in peer['packets']:
        if p['transport'] != 'tcp':
            continue
        rows = flows[p['flow_id']]
        if len(rows) < WINDOW:
            flags = p['tcp_flags']
            sign = {'client_to_server': 1, 'server_to_client': -1}[p['direction']]
            rows.append([p['capture_elapsed_ns'], sign*p['ip_bytes'], int(flags['syn'])+2*int(flags['ack'])])
    for rows in flows.values():
        if rows:
            start = rows[0][0]
            for row in rows:
                row[0] -= start
    return peer['run_id'], list(flows.values())


def build():
    captures = []
    runs, projects = set(), set()
    for name, digest in ARCHIVES.items():
        blob = subprocess.check_output(['git', 'show', COMMIT+':research/'+name+'/reports.zip'],
                                       cwd=ROOT, env=dict(os.environ, GIT_NO_LAZY_FETCH='1'))
        if hashlib.sha256(blob).hexdigest() != digest:
            raise ValueError('archive digest')
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for path, split in project_files(name):
                doc = json.loads(archive.read(path))
                if split == 'apps':
                    project = doc['project']
                else:
                    project, = doc['projects']
                    if doc['status'] != 'pass' or project['transport'] != 'rogue_split' or not project['paired']:
                        raise ValueError('unpaired experiment')
                if project['project'] in projects:
                    raise ValueError('duplicate project')
                projects.add(project['project'])
                for label, src in [('rogue', project['observation']), *project['https'].items()]:
                    if label not in ('rogue', 'full', 'resume', 'direct'):
                        raise ValueError('unknown ground truth')
                    run, flows = reduce_capture(src)
                    if run in runs:
                        raise ValueError('duplicate source')
                    runs.add(run)
                    captures.append(dict(day=name[-8:], split=split, scenario=Path(path).stem,
                                         label=label, flows=flows))
    payload = json.dumps(dict(version=1, commit=COMMIT, archives=ARCHIVES, captures=captures),
                         sort_keys=True, separators=(',', ':')).encode()
    return payload


if __name__ == '__main__':
    payload = build()
    path = ROOT/'traffic_detection/calibration.json.gz'
    path.write_bytes(gzip.compress(payload, mtime=0))
    print(path, hashlib.sha256(payload).hexdigest())
