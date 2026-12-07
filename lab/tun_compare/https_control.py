"""Paired HTTPS negative controls observed on the same isolated pre-TUN path."""
import base64
from collections import Counter, defaultdict
import gzip
import hashlib
import json
import os

from report_store import read_report
from signatures import inspect
from workload import CLIENT, LEFT, RIGHT, RESOURCE

STACKS = ('go', 'openssl')
SCRIPT = '/work/tun_compare/web_fixture.py'
EXPECTED = {f'{c}-{s}' for s in STACKS for c in STACKS}
MATCHED = ('plain','mutual')


def attach(doc, root, deploy, matched_peer=None):
    from copy import deepcopy
    nodes = doc['services']
    binary = str(root/'webprobe')+':/webprobe:ro'
    for stack in STACKS:
        node = deepcopy(nodes['resource'])
        del node['networks']
        node['network_mode'] = 'service:server'
        node['volumes'] += [str(deploy/'runtime'/f)+':/certs/'+f+':ro'
                            for f in ('server.crt','server.key')]
        if stack=='go':
            node['volumes'].append(binary)
            node['entrypoint'] = ['/webprobe']
            node['command'] = ['serve']
        else:
            node['command'] = [SCRIPT,'serve']
        nodes['web-'+stack] = node
    nodes['client']['volumes'] += [binary,str(deploy/'runtime/ca.crt')+':/ca.crt:ro']
    if matched_peer:
        binary = str(root/'matched')+':/matched:ro'
        ca = str(deploy/'runtime/ca.crt')+':/certs/ca.crt:ro'
        # Only the short-lived control process sees the throwaway peer key.
        ctrl = deepcopy(nodes['resource'])
        del ctrl['networks']
        ctrl.update(network_mode='service:client',command=['-c','import signal; signal.pause()'],
                    volumes=[binary,ca,*[str(matched_peer/f)+':/certs/'+f+':ro' for f in ('peer.key','peer.crt')]])
        nodes['control-client'] = ctrl
        for mode in MATCHED:
            service = deepcopy(nodes['web-go'])
            service.update(entrypoint=['/matched'],command=['serve',mode])
            service['volumes'] += [binary,ca]
            nodes['web-'+mode] = service


def path_mtu(execute, network, mtu):
    readback = []
    for role in ('client','router'):
        for item in (network[role] if role=='router' else [network[role]]):
            iface = item['interface']
            execute(role,'ip','link','set','dev',iface,'mtu',str(mtu))
            readback.append(json.loads(execute(role,'ip','-j','link','show','dev',iface))[0]['mtu'])
    # The server's eth0 also faces the resource. Reducing its link MTU
    # would silently shrink the inner path and can black-hole DF packets.
    # The router SNATs the outside connection to RIGHT, so set a /32 metric.
    iface = network['server']['interface']
    execute('server','ip','-4','route','add',RIGHT+'/32','dev',iface,'mtu',str(mtu))
    route = execute('server','ip','-4','route','show','exact',RIGHT+'/32').split()
    inner = execute('server','ip','-4','route','get',RESOURCE).split()
    link_mtu = json.loads(execute('server','ip','-j','link','show','dev',iface))[0]['mtu']
    if (route[0] not in (RIGHT,RIGHT+'/32') or route[route.index('dev')+1]!=iface or
            inner[0]!=RESOURCE or inner[inner.index('dev')+1]!=iface or 'mtu' in inner or link_mtu!=1500):
        raise ValueError('outer and resource MTUs are not isolated')
    network['server']['outer_route'] = ' '.join(route)
    network['server']['resource_link_mtu'] = link_mtu
    readback.append(int(route[route.index('mtu')+1]))
    if readback != [mtu]*4:
        raise ValueError('path MTU not applied')
    return readback


def capture_pairs(cmd, compose, work, project, image, execute, up, ids, wait_for, matched=False):
    from aligned import capture
    result = {}
    if matched:
        up('control-client')
    for server in STACKS+(MATCHED if matched else ()):
        service = 'web-'+server
        up(service)
        wait_for(lambda: 'https ready' in cmd(['docker','logs',ids[service]]))
        clients = ('matched',) if server in MATCHED else STACKS
        if server == 'mutual':
            clients += ('parallel',)
        for client in clients:
            sensor = capture.start(cmd, compose, work, os.environ, project, image, 'router', LEFT, CLIENT, 4433, 'tcp')
            try:
                args = ['/webprobe'] if client=='go' else ['python3',SCRIPT]
                responses = []
                if client == 'parallel':
                    responses.append(execute('control-client','/matched',LEFT,server,'parallel',user=True))
                    capture.checkpoint(cmd,sensor,1)
                else:
                    for i in range(2):
                        if i:
                            capture.checkpoint(cmd,sensor,1)
                        if client=='matched':
                            responses.append(execute('control-client','/matched',LEFT,server,user=True))
                        else:
                            responses.append(execute('client',*args,LEFT,user=True))
            finally:
                data = capture.stop(cmd, sensor)
            archive = gzip.compress(json.dumps(data,separators=(',',':')).encode(),mtime=0)
            result[client+'-'+server] = {'responses': responses, 'sha256': hashlib.sha256(archive).hexdigest(),
                'metadata_gzip_base64': base64.b64encode(archive).decode(),
                'flows': web_rows(data,project,client == 'parallel')}
        cmd(['docker','stop','-t','1',ids[service]])
    if matched:
        cmd(['docker','stop','-t','1',ids['control-client']])
    verify(result,project,matched,parallel='primed' if matched else False)
    return result


def web_rows(data,project,parallel=False):
    rows = inspect(data,project,'https')
    if parallel:
        if [r['phase'] for r in rows] != ['tcp','tcp']:
            raise ValueError('expected two parallel HTTPS connections')
        # Require the small requests to occur inside the large response, excluding FINs and ACKs.
        times = [[p['capture_elapsed_ns'] for p in data['packets'] if p['flow_id']==r['flow']
                  and p['direction']=='server_to_client' and p['ip_bytes']>60 and not p['tcp_flags']['syn']]
                 for r in rows]
        if not (len(times[1]) >= 12 and times[0] and times[0][0] < times[1][0] < times[1][-1] < times[0][-1]):
            raise ValueError('missing overlapping HTTPS replies')
        return [dict(row,phase=phase) for row,phase in zip(rows,('bulk','polling'))]
    # A checkpoint between the two sequential HTTP connections.
    if [r['phase'] for r in rows] != ['tcp','udp']:
        raise ValueError('expected two fresh HTTPS connections')
    return [dict(row,phase=phase) for row,phase in zip(rows,('first','second'))]


def verify(controls,project,matched=False,parallel=False):
    labels = EXPECTED | ({'matched-'+m for m in MATCHED} if matched else set())
    if parallel:
        labels.add('parallel-mutual')
    if set(controls)!=labels:
        raise ValueError('missing HTTPS stack')
    sensors = set()
    for label,control in controls.items():
        archive = base64.b64decode(control['metadata_gzip_base64'],validate=True)
        data = json.loads(gzip.decompress(archive))
        expected = 'HTTP/2.0 262144' if label=='go-go' else 'HTTP/1.1 262144'
        if label.startswith('matched-'):
            expected = 'HTTP/2.0 262144 '+label.split('-',1)[1]
        concurrent = label == 'parallel-mutual'
        pulses = '4+12x96' if parallel == 'primed' else '12x96'
        responses = ['HTTP/2.0 262144 mutual parallel ' + pulses] if concurrent else [expected]*2
        if (control['responses'] != responses or data['run_id'] in sensors
                or hashlib.sha256(archive).hexdigest()!=control['sha256']
                or web_rows(data,project,concurrent)!=control['flows']):
            raise ValueError('invalid HTTPS control evidence')
        sensors.add(data['run_id'])


def analyze(reports):
    from run import validate
    from traffic_detection.prefixes import compare
    seen, certs = set(), set()
    references = {}
    samples = defaultdict(lambda:defaultdict(list))
    pairs = defaultdict(lambda:defaultdict(Counter))
    decisions = defaultdict(lambda:defaultdict(Counter))
    for report in reports:
        if (report['status']!='pass' or not report.get('https_mtu')
                or report.get('matched_https')!=reports[0].get('matched_https')
                or report.get('http2')!=reports[0].get('http2')
                or any(report[k]!=reports[0][k] for k in ('docker','images','go_gateway','sources',
                                                           'binary_sha256','webprobe_sha256'))):
            raise ValueError('incompatible HTTPS observations')
        validate(report)
        key = report['https_mtu']
        if report['certificate_sha256'] in certs:
            raise ValueError('expected fresh server credentials')
        certs.add(report['certificate_sha256'])
        for block in report['projects']:
            server = block['network']['server']
            route = server['outer_route'].split()
            if (server['resource_link_mtu']!=1500 or route[0] not in (RIGHT,RIGHT+'/32')
                    or route[route.index('dev')+1]!=server['interface']
                    or int(route[route.index('mtu')+1])!=key):
                raise ValueError('unverified server MTU separation')
            if block['project'] in seen:
                raise ValueError('duplicate project')
            seen.add(block['project'])
            for label,obs in [(block['transport'],block['observation']),*block['https'].items()]:
                values = [tuple(f['prefix']) if f['prefix'] else None for f in obs['flows']]
                decisions[key][label].update(f['verdict'] for f in obs['flows'])
                # New series contain only rogue_split. Its first connection
                # is the TCP reference, and the UDP sample stays in the set.
                if label==(report['only'] or 'rogue') and key not in references and values[0]:
                    references[key] = values[0]
                    if len(values)>1:
                        samples[key][label].extend(values[1:])
                else:
                    samples[key][label].extend(values)
                if len(values)==2:
                    counts = pairs[key][label]
                    counts['pairs'] += 1
                    counts['complete'] += int(all(values))
                    counts['equal'] += int(all(values) and values[0]==values[1])
    return {mtu:{'prefixes':compare([references[mtu]],groups), 'pairs':dict(pairs[mtu]),
                 'verdicts':dict(decisions[mtu])} for mtu,groups in samples.items()}


if __name__=='__main__':
    import argparse
    from pathlib import Path
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('observations',nargs='+',type=Path)
    print(json.dumps(analyze([read_report(p) for p in parser.parse_args().observations]),indent=2))
