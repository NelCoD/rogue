"""Local Docker peer resource snapshots using cumulative Engine counters.

No sockets are mounted into experiment containers. All values are measured
from the host and remain descriptive because candidate topologies differ.
"""
import http.client
import json
import os
import re
import socket
import subprocess
import time
from urllib.parse import quote


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=10)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def docker_socket():
    host = os.environ.get('DOCKER_HOST')
    context = os.environ.get('DOCKER_CONTEXT')
    if context or not host:
        if not context:
            context = subprocess.check_output(['docker','context','show'],text=True,timeout=10).strip()
        data = json.loads(subprocess.check_output(['docker','context','inspect',context],text=True,timeout=10))
        host = data[0]['Endpoints']['docker']['Host']
    if not isinstance(host,str) or not host.startswith('unix:///'):
        raise ValueError('only local Docker sockets are supported')
    return host[len('unix://'):]


def snapshot(compose, roles, cwd=None, env=None):
    """Read one cumulative counter per role, retaining explicit errors."""
    result={'status':'ok','roles':{},'scope':'peer containers; ethernet interfaces only; snapshots sequential'}
    try:
        path=docker_socket()
        for role in roles:
            cid=subprocess.check_output(compose+['ps','-q',role],text=True,timeout=10,cwd=cwd,env=env).strip()
            if not re.fullmatch(r'[0-9a-f]{12,64}',cid): raise ValueError('invalid container ID')
            conn=UnixHTTPConnection(path)
            try:
                conn.request('GET','/v1.41/containers/'+quote(cid,safe='')+'/stats?stream=false')
                response=conn.getresponse()
                if response.status!=200: raise ValueError('Docker stats unavailable')
                raw=json.loads(response.read())
            finally: conn.close()
            cpu=raw.get('cpu_stats',{}).get('cpu_usage',{}).get('total_usage')
            networks=raw.get('networks')
            if type(cpu) is not int or cpu<0 or not isinstance(networks,dict): raise ValueError('incomplete Docker stats')
            eth={name:stats for name,stats in networks.items() if re.fullmatch(r'eth[0-9]+',name)}
            if not eth: raise ValueError('ethernet counters missing')
            if any(type(stats.get(k)) is not int or stats[k]<0 for stats in eth.values() for k in ('rx_bytes','tx_bytes')):
                raise ValueError('invalid network counters')
            result['roles'][role]={'container_id':cid,'monotonic_ns':time.monotonic_ns(),'cpu_total_ns':cpu,
                'interfaces':{name:{k:stats[k] for k in ('rx_bytes','tx_bytes')} for name,stats in eth.items()},
                'memory_usage_bytes':raw.get('memory_stats',{}).get('usage')}
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,json.JSONDecodeError) as exc:
        result['status']='unavailable'; result['error_type']=type(exc).__name__
    return result


def delta(before,after):
    """Compute deltas only when identities, interfaces and counters match."""
    if (before.get('status')!='ok' or after.get('status')!='ok' or not before.get('roles')
            or set(before.get('roles',{}))!=set(after.get('roles',{}))):
        return {'status':'unavailable','reason':'missing snapshot or role mismatch'}
    roles={}
    for role,a in before['roles'].items():
        b=after['roles'][role]
        if a['container_id']!=b['container_id'] or set(a['interfaces'])!=set(b['interfaces']):
            return {'status':'unavailable','reason':'container or interface changed'}
        cpu=b['cpu_total_ns']-a['cpu_total_ns']; elapsed=b['monotonic_ns']-a['monotonic_ns']
        interfaces={name:{k:b['interfaces'][name][k]-values[k] for k in ('rx_bytes','tx_bytes')}
                    for name,values in a['interfaces'].items()}
        if cpu<0 or elapsed<=0 or any(v<0 for counters in interfaces.values() for v in counters.values()):
            return {'status':'unavailable','reason':'counter or clock moved backwards'}
        roles[role]={'cpu_ns':cpu,'elapsed_ns':elapsed,'interfaces':interfaces,
                     'memory_usage_before_bytes':a.get('memory_usage_bytes'),'memory_usage_after_bytes':b.get('memory_usage_bytes')}
    return {'status':'ok','roles':roles,'peer_cpu_ns':sum(x['cpu_ns'] for x in roles.values()),
            'peer_ethernet_bytes':sum(sum(d.values()) for row in roles.values() for d in row['interfaces'].values()),
            'scope':'sum of peer cgroup CPU and all peer ethernet RX/TX; includes multiple boundaries and measurement overhead'}
