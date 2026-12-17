"""Run only inside disposable bridge namespaces. No host networking."""
import json
from pathlib import Path
import subprocess
import sys
import time

from workload import CLIENT, SERVER, RESOURCE, LEFT, RIGHT

TUN = '10.253.240.2'


def cmd(*args, **kw):
    return subprocess.check_output(args, text=True, timeout=10, **kw).strip()


def off(address):
    from segmentation import disable_udp_segmentation
    result = json.loads(cmd('python3','/work/acceptance/offload_control.py',address,'off'))
    if not result['matched'] or any(x is not False for x in result['after'].values()):
        raise RuntimeError('offload readback failed: '+str(result))
    result['udp_segmentation'] = disable_udp_segmentation(result['interface'])
    return result


def setup(role):
    if role not in ('client', 'server', 'router'):
        raise ValueError('unknown lab role')
    if cmd('ip','-4','route','show','default'):
        raise RuntimeError('unexpected default route')
    if role == 'router':
        # Only forward between outer endpoints. The resource has no routed
        # path from the front LAN, even if a client installs an extra route.
        rules = f'''table ip bench {{
          chain prerouting {{
            type nat hook prerouting priority dstnat; policy accept;
            ip saddr {CLIENT} ip daddr {LEFT} tcp dport 4433 dnat to {SERVER}
            ip saddr {CLIENT} ip daddr {LEFT} udp dport {{ 12000 }} dnat to {SERVER}
          }}
          chain postrouting {{
            type nat hook postrouting priority srcnat; policy accept;
            ip saddr {CLIENT} ip daddr {SERVER} snat to {RIGHT}
          }}
          chain forward {{
            type filter hook forward priority filter; policy drop;
            ip length > 1500 counter
            ip saddr {CLIENT} ip daddr {SERVER} ct status dnat accept
            ip saddr {SERVER} ip daddr {CLIENT} ct state established,related accept
          }}
        }}'''
        cmd('nft', '-f', '-', input=rules)
        return [off(LEFT), off(RIGHT)]
    client = role == 'client'
    result = off(CLIENT if client else SERVER)
    if client:
        route = subprocess.run(['ip','-4','route','get',RESOURCE], capture_output=True, text=True)
        if route.returncode == 0 or 'unreachable' not in route.stderr.lower():
            raise RuntimeError('direct path exists or cannot be checked')
        result['no_resource_route'] = True
    return result


def shape(delay, loss, seed):
    import interfaces
    result = {}
    for i, (direction, addr) in enumerate((('down', LEFT), ('up', RIGHT))):
        dev = interfaces.find_interface(addr)
        if delay is not None:
            old = json.loads(cmd('tc','-j','qdisc','show','dev',dev))
            if any(q['kind']=='netem' for q in old):
                cmd('tc','qdisc','del','dev',dev,'root')
            args = ['tc','qdisc','add','dev',dev,'root','netem','limit','8192']
            if delay:
                args += ['delay',f'{delay}ms']
            if loss:
                args += ['loss','random',f'{loss}%','seed',str(seed+i)]
            cmd(*args)
        q, = [q for q in json.loads(cmd('tc','-j','-s','qdisc','show','dev',dev)) if q['kind']=='netem']
        result[direction] = q
    chain = json.loads(cmd('nft','-j','list','chain','ip','bench','forward'))['nftables']
    result['oversize'], = [expr['counter']['packets'] for item in chain
                           for expr in item.get('rule', {}).get('expr', []) if 'counter' in expr]
    return result


def ready():
    dev = 'vpntest0'
    mtu_file = Path('/sys/class/net', dev, 'mtu')
    deadline = time.monotonic() + 15
    # The fixture adds the address, raises the interface and installs the
    # resource route in separate commands. An address alone is not readiness.
    while time.monotonic() < deadline:
        try:
            mtu = int(mtu_file.read_text())
            if mtu == 1400 and TUN + '/30' in cmd('ip', '-4', 'addr', 'show', 'dev', dev).split():
                route = cmd('ip', 'route', 'get', RESOURCE).split()
                fields = dict(zip(route, route[1:]))
                if fields.get('dev') == dev and fields.get('src') == TUN:
                    return {'interface': dev, 'mtu': mtu, 'route': ' '.join(route)}
        except (FileNotFoundError, subprocess.CalledProcessError):
            pass
        time.sleep(.1)
    raise RuntimeError('timed out waiting for TUN address, MTU 1400 and application route')


def main(args):
    if args[0]=='setup':
        return setup(*args[1:])
    if args[0]=='shape':
        return shape(*map(int,args[1:]))
    if args[0]=='stats':
        return shape(None,None,None)
    if args[0]=='route':
        return ready()
    if args[0]=='rogue':
        import fixture
        with fixture.test_tun(RESOURCE, '10.246.3.11') as fd:
            if fd != 3:
                raise RuntimeError('expected fd 3')
            subprocess.run(['/bench','-test.run=^TestLabRelay$', '-test.v'], pass_fds=(fd,), check=True)
    if args[0]=='blocked':
        # A missing route and a failed echo are both acceptable after teardown.
        import socket
        with socket.socket() as s:
            s.settimeout(1)
            try:
                s.connect((RESOURCE,11000))
                s.sendall(bytes(16))
                return not bool(s.recv(20))
            except OSError:
                return True


if __name__=='__main__':
    print(json.dumps(main(sys.argv[1:])))
