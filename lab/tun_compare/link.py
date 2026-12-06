"""Run only inside disposable bridge namespaces. No host networking."""
import json
from pathlib import Path
import subprocess
import sys
import time

from workload import CLIENT, SERVER, RESOURCE, LEFT, RIGHT

TUN = '10.253.240.2'
IFACES = {'rogue': 'vpntest0', 'awg': 'awg0', 'xray': 'rogue0'}


def cmd(*args, **kw):
    return subprocess.check_output(args, text=True, timeout=10, **kw).strip()


def off(address):
    from segmentation import disable_udp_segmentation
    result = json.loads(cmd('python3','/work/packet_dataset/offload_control.py',address,'off'))
    if not result['matched'] or any(x is not False for x in result['after'].values()):
        raise RuntimeError('offload readback failed: '+str(result))
    result['udp_segmentation'] = disable_udp_segmentation(result['interface'])
    return result


def setup(role, name):
    if cmd('ip','-4','route','show','default'):
        raise RuntimeError('unexpected default route')
    if role == 'router':
        # Only forward between outer endpoints. The resource has no routed
        # path from the front LAN, even if a client installs an extra route.
        rules = f'''table ip bench {{
          chain prerouting {{
            type nat hook prerouting priority dstnat; policy accept;
            ip saddr {CLIENT} ip daddr {LEFT} tcp dport 4433 dnat to {SERVER}
            ip saddr {CLIENT} ip daddr {LEFT} udp dport {{ 51820, 12000 }} dnat to {SERVER}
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
    elif name == 'awg':
        cmd('nft', '-f', '-', input=f'''table ip bench {{
          chain forward {{
            type filter hook forward priority filter; policy drop;
            iifname "awg0" ip saddr {TUN} ip daddr {RESOURCE} accept
            oifname "awg0" ip saddr {RESOURCE} ip daddr {TUN} ct state established,related accept
          }}
          chain postrouting {{
            type nat hook postrouting priority srcnat; policy accept;
            iifname "awg0" ip saddr {TUN} ip daddr {RESOURCE} masquerade
          }}
        }}''')
    return result


def shape(delay, loss, seed):
    import packet_capture
    result = {}
    for i, (direction, addr) in enumerate((('down', LEFT), ('up', RIGHT))):
        dev = packet_capture.find_interface(addr)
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


def awg(role):
    daemon = subprocess.Popen(['amneziawg-go','-f','awg0'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if Path('/var/run/amneziawg/awg0.sock').exists():
                break
            time.sleep(.05)
        client = role == 'client'
        # Pass the private key as a file only. Default AWG profile, one peer.
        args = ['awg','set','awg0','private-key','/private','listen-port','51821' if client else '51820',
                'peer',Path('/peer.pub').read_text().strip(),'allowed-ips',(RESOURCE if client else TUN)+'/32']
        if client:
            args += ['endpoint',LEFT+':51820']
        cmd(*args)
        cmd('ip','address','add',(TUN if client else '10.253.240.1')+'/30','dev','awg0')
        cmd('ip','link','set','dev','awg0','mtu','1400','up')
        print('awg ready', flush=True)
        raise RuntimeError('AWG exited: '+str(daemon.wait()))
    finally:
        daemon.terminate()


def ready(name):
    dev = IFACES[name]
    for _ in range(150):
        if Path('/sys/class/net', dev).exists() and TUN+'/30' in cmd('ip','-4','addr','show','dev',dev):
            break
        time.sleep(.1)
    if name != 'rogue':
        cmd('ip','route','add',RESOURCE+'/32','dev',dev,'src',TUN)
    route = cmd('ip','route','get',RESOURCE).split()
    if route[route.index('dev')+1]!=dev or route[route.index('src')+1]!=TUN:
        raise RuntimeError('application route bypasses TUN')
    mtu = int(Path('/sys/class/net',dev,'mtu').read_text())
    if mtu != 1400:
        raise RuntimeError(f'wrong TUN MTU: {mtu}')
    return {'interface':dev, 'mtu':mtu, 'route':' '.join(route)}


def main(args):
    if args[0]=='setup':
        return setup(*args[1:])
    if args[0]=='shape':
        return shape(*map(int,args[1:]))
    if args[0]=='stats':
        return shape(None,None,None)
    if args[0]=='route':
        return ready(args[1])
    if args[0]=='awg':
        awg(args[1])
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
