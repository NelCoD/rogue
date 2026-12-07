"""Network controls inside disposable site-observer containers only."""
import json
import sys

import link
from workload import CLIENT, LEFT, RESOURCE, RIGHT, TCP, UDP


def control(mode):
    link.cmd('nft','flush','chain','ip','bench','prerouting')
    if mode=='nat':
        link.cmd('nft','flush','chain','ip','bench','postrouting')
        link.cmd('nft','flush','chain','ip','bench','forward')
        link.cmd('nft','-f','-',input=f'''
        table ip bench {{
          chain prerouting {{
            ip saddr {CLIENT} ip daddr {LEFT} tcp dport 4433 dnat to {RESOURCE}:{TCP}
            ip saddr {CLIENT} ip daddr {LEFT} udp dport {{ 53, {UDP} }} dnat to {RESOURCE}
          }}
          chain postrouting {{
            ip saddr {CLIENT} ip daddr {RESOURCE} snat to {RIGHT}
          }}
          chain forward {{
            ip length > 1500 counter
            ip saddr {CLIENT} ip daddr {RESOURCE} ct status dnat accept
            ip saddr {RESOURCE} ip daddr {CLIENT} ct state established,related accept
          }}
        }}''')


def shape(role, *params):
    import packet_capture
    dev = packet_capture.find_interface({'router':LEFT,'client':CLIENT}[role])
    if params:
        delay,jitter,loss,seed = params
        args = ['tc','qdisc','replace','dev',dev,'root','netem','limit','8192']
        if delay:
            args += ['delay',f'{delay}ms']
        if jitter:
            args += [f'{jitter}ms']
        if loss:
            args += ['loss','random',f'{loss}%']
        if loss or jitter:
            args += ['seed',str(seed)]
        link.cmd(*args)
    q, = [q for q in json.loads(link.cmd('tc','-j','-s','qdisc','show','dev',dev)) if q['kind']=='netem']
    return q


if __name__ == '__main__':
    if sys.argv[1]=='control':
        control(sys.argv[2])
    elif sys.argv[1]=='shape':
        print(json.dumps(shape(sys.argv[2],*map(int,sys.argv[3:]))))
    else:
        raise ValueError('unexpected operation')
