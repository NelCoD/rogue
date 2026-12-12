"""Build both test peers in a temporary directory without writing to either product tree."""
import hashlib
import json
from pathlib import Path
import resume_overlay

HERE = Path(__file__).resolve().parent
CODEC = HERE/'udp_shape/codec.go'
VERSION = 'udp-batch-pad15-v1'
CLIENT = [('fmt.Println("dual relay ready")',
           'channel = &labUDPConn{Conn: channel}\n\t\t\tfmt.Println("lab udp batch pad15")\n\t\t\tfmt.Println("dual relay ready")')]
SERVER = [('fmt.Println("paired")',
           'padded := &labUDPConn{Conn: c}\n\t\tfmt.Println("lab udp batch pad15")\n\t\tfmt.Println("paired")'),
          ('s.flush(c, 1)', 's.flush(padded, 1)'), ('s.receive(c, 1)', 's.receive(padded, 1)')]


def overlay(folder, source, replacements):
    text = source.read_text(encoding='utf-8')
    for old, new in replacements:
        if text.count(old) != 1:
            raise ValueError('unexpected UDP hook in ' + source.name)
        text = text.replace(old, new)
    target = folder/source.name
    target.write_bytes(text.encode())
    virtual = source.with_name('lab_udp_shape_linux.go')
    if virtual.exists():
        raise ValueError('overlay target already exists')
    spec = folder/(source.stem + '.json')
    codec = CODEC
    if source.parent.name == 'core':
        codec = folder/'client_codec.go'
        codec.write_text(CODEC.read_text().replace('package main', 'package core', 1))
    spec.write_text(json.dumps({'Replace': {str(source):str(target), str(virtual):str(codec)}}))
    return '-overlay=' + str(spec)


def build(cmd, root, core, env, report, resume=False):
    go = core.parents[1]/'server/go'
    if resume:
        client, server = resume_overlay.specs(root, core, go)
    else:
        server = overlay(root, go/'relay_linux.go', SERVER)
        client = overlay(root, core/'flow.go', CLIENT)
    output = root/'rogue-go'
    cmd(['go','build',server,'-mod=readonly','-trimpath','-buildvcs=false','-o',str(output),'.'],
        cwd=go,env=env,timeout=180)
    native = report['go_gateway']
    report['lab_udp'] = dict(version=resume_overlay.VERSION if resume else VERSION, base_binary=native['binary'])
    native['binary'] = hashlib.sha256(output.read_bytes()).hexdigest()
    return client


def verify(report, block):
    experiment = report.get('lab_udp')
    sources = report.get('sources',{})
    codec = 'lab/tun_compare/udp_shape/codec.go' in sources
    resume = 'lab/tun_compare/resume_overlay.py' in sources
    if not experiment and not codec and not resume and 'lab_udp_verified' not in block:
        return
    if (not experiment or codec == resume
            or experiment.get('version') != (resume_overlay.VERSION if resume else VERSION)
            or 'lab/tun_compare/udp_overlay.py' not in report['sources']
            or report['only'] != 'rogue_split' or report['http2'] != 'flows'
            or len(experiment.get('base_binary','')) != 64
            or experiment['base_binary'] == report['go_gateway']['binary']
            or block.get('lab_udp_verified') != ['entry','exit']):
        raise ValueError('unverified UDP overlay')
