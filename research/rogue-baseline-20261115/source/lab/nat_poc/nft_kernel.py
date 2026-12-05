"""Fixed-purpose nftables Netlink encoder for disposable test namespaces.

Installs only static lab rules; no packet processing occurs in this module.
Protocol: Linux nf_tables UAPI, NETLINK_NETFILTER. Not production tooling.
"""
import errno
import ipaddress
import json
import os
import socket
import struct

NETLINK_NETFILTER=12
REQUEST=1; ACK=4; EXCL=0x200; CREATE=0x400; APPEND=0x800
NESTED=0x8000
SUBSYS=10


def attr(kind,value):
    n=4+len(value)
    return struct.pack('=HH',n,kind)+value+b'\0'*((-n)%4)

def string(kind,value): return attr(kind,value.encode('ascii')+b'\0')
def number(kind,value): return attr(kind,struct.pack('!I',value&0xffffffff))
def nest(kind,value): return attr(kind|NESTED,value)
def gen(family=socket.AF_INET,resid=0): return struct.pack('!BBH',family,0,resid)
def message(kind,flags,seq,data): return struct.pack('=IHHII',16+len(data),kind,flags,seq,0)+data


def transaction(operations):
    """Apply changes atomically; any rejected operation raises OSError."""
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,NETLINK_NETFILTER) as sock:
        sock.settimeout(4); sock.bind((0,0))
        parts=[message(0x10,REQUEST,1,gen(socket.AF_UNSPEC,SUBSYS))]
        pending={}
        for seq,(op,data) in enumerate(operations,2):
            pending[seq]=op
            flags=REQUEST|ACK|CREATE|(APPEND if op==6 else EXCL)
            parts.append(message((SUBSYS<<8)|op,flags,seq,gen()+data))
        parts.append(message(0x11,REQUEST,len(operations)+2,gen(socket.AF_UNSPEC,SUBSYS)))
        sock.send(b''.join(parts))
        while pending:
            data=sock.recv(65536); pos=0
            while pos+16<=len(data):
                size,kind,flags,seq,pid=struct.unpack_from('=IHHII',data,pos)
                if size<16 or pos+size>len(data): raise ValueError('invalid netlink reply')
                if kind==2:
                    error=struct.unpack_from('=i',data,pos+16)[0]
                    if error: raise OSError(-error,os.strerror(-error),f'nft operation {pending.get(seq,seq)}')
                    pending.pop(seq,None)
                pos+=(size+3)&~3


def table(name): return (0,string(1,name))


def chain(table_name,name,kind,hook,priority,policy=1):
    data=string(1,table_name)+string(3,name)+nest(4,number(1,hook)+number(2,priority))+number(5,policy)+string(7,kind)
    return (3,data)


def expr(name,data=b''):
    return nest(1,string(1,name)+nest(2,data))


def bytes_match(base,offset,data):
    load=expr('payload',number(1,1)+number(2,base)+number(3,offset)+number(4,len(data)))
    compare=expr('cmp',number(1,1)+number(2,0)+nest(3,attr(1,data)))
    return load+compare

def ip_match(offset,address): return bytes_match(1,offset,socket.inet_aton(address))


def counter(): return expr('counter')


def accept():
    return expr('immediate',number(1,0)+nest(2,nest(2,number(1,1))))


def nat(nat_type,address):
    immediate=expr('immediate',number(1,1)+nest(2,attr(1,socket.inet_aton(address))))
    return immediate+expr('nat',number(1,nat_type)+number(2,socket.AF_INET)+number(3,1))


def rule(table_name,chain_name,expressions):
    return (6,string(1,table_name)+string(2,chain_name)+nest(4,expressions))


def lab_rules(role,prefix):
    """Exact test-only addresses; FORWARD defaults to drop in both peers."""
    if role not in ('client','server'): raise ValueError('invalid peer')
    parts=prefix.split('.')
    if len(parts)!=2 or any(not p.isascii() or not p.isdecimal() or str(int(p))!=p or not 0<=int(p)<=255 for p in parts):
        raise ValueError('prefix must be canonical IPv4 /16')
    net=ipaddress.ip_network(prefix+'.0.0/16')
    private=[ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
    if not any(net.subnet_of(x) for x in private) or net.overlaps(ipaddress.ip_network('10.253.240.0/30')):
        raise ValueError('prefix must be private and disjoint from TUN')
    # Parse the complete address, never accept a CIDR or expression from input.
    app=prefix+'.1.2'; resource=prefix+'.3.3'; trap=prefix+'.3.4'; name='rogue_lab'
    for address in (app,resource,trap,prefix+'.1.20',prefix+'.1.21',prefix+'.3.2'):
        socket.inet_aton(address)
    ops=[table(name),chain(name,'forward','filter',2,0,0),
         chain(name,'prerouting','nat',0,-100),chain(name,'postrouting','nat',4,100)]
    for source,dest in ((app,resource),(resource,app)):
        ops.append(rule(name,'forward',ip_match(12,source)+ip_match(16,dest)+counter()+accept()))
    if role=='client':
        # Only a bounded ICMP fragmentation-needed response from the server's
        # fixed lab router address; other addresses/protocols still fall to DROP.
        ops.append(rule(name,'forward',ip_match(12,prefix+'.1.254')+ip_match(16,app)+
                        bytes_match(1,9,b'\x01')+bytes_match(2,0,b'\x03\x04')+counter()+accept()))
    # Count packets which fall through to the DROP chain policy.
    ops.append(rule(name,'forward',counter()))
    if role=='client':
        for alias,dest in ((prefix+'.1.20',resource),(prefix+'.1.21',trap)):
            ops.append(rule(name,'prerouting',ip_match(12,app)+ip_match(16,alias)+counter()+nat(1,dest)))
    else:
        ops.append(rule(name,'postrouting',ip_match(12,app)+ip_match(16,resource)+counter()+nat(0,prefix+'.3.2')))
    return ops


def attributes(data):
    result=[]; pos=0
    while pos<len(data):
        if pos+4>len(data): raise ValueError('truncated netlink attribute')
        size,kind=struct.unpack_from('=HH',data,pos)
        if size<4 or pos+size>len(data): raise ValueError('invalid netlink attribute')
        result.append((kind&0x3fff,data[pos+4:pos+size])); pos+=(size+3)&~3
    return result


def dump_rules():
    """Read kernel rule expressions and counters for this namespace only."""
    result=[]
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,NETLINK_NETFILTER) as sock:
        sock.settimeout(4); sock.bind((0,0))
        sock.send(message((SUBSYS<<8)|7,REQUEST|0x300,1,gen()))
        while True:
            chunk=sock.recv(65536); pos=0
            while pos+16<=len(chunk):
                size,kind,flags,seq,pid=struct.unpack_from('=IHHII',chunk,pos)
                if size<16 or pos+size>len(chunk): raise ValueError('invalid rule dump')
                body=chunk[pos+16:pos+size]; pos+=(size+3)&~3
                if kind==3: return result
                if kind==2:
                    err=struct.unpack_from('=i',body)[0]
                    if err: raise OSError(-err,os.strerror(-err))
                    continue
                if kind!=((SUBSYS<<8)|6): continue
                fields=attributes(body[4:]); values={k:v for k,v in fields}
                if values.get(1,b'').rstrip(b'\0')!=b'rogue_lab': continue
                row={'chain':values[2].rstrip(b'\0').decode('ascii'),'expressions':[],'counters':[]}
                for typ,element in attributes(values[4]):
                    if typ!=1: raise ValueError('unexpected expression element')
                    items=dict(attributes(element)); name=items[1].rstrip(b'\0').decode('ascii')
                    row['expressions'].append(name)
                    if name=='counter':
                        metrics=dict(attributes(items[2])); row['counters'].append({
                            'bytes':struct.unpack('!Q',metrics[1])[0],
                            'packets':struct.unpack('!Q',metrics[2])[0]})
                result.append(row)


def atomic_probe():
    """Prove a rejected batch did not leave its first create behind."""
    try: transaction([table('rogue_atomic'),table('rogue_atomic')])
    except OSError as exc:
        if exc.errno!=errno.EEXIST: raise
    else: raise RuntimeError('duplicate table unexpectedly accepted')
    transaction([table('rogue_atomic')])
    return {'duplicate_rejected':True,'rollback_verified':True}


if __name__=='__main__':
    import sys
    if sys.argv[1:]==['atomic-probe']:
        print(json.dumps(atomic_probe())); raise SystemExit(0)
    if len(sys.argv)!=3: raise SystemExit('usage: nft_kernel.py client|server private-prefix')
    transaction(lab_rules(sys.argv[1],sys.argv[2])); print('nftables lab rules installed inside network namespace')
