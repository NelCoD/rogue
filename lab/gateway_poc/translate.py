"""Bounded one-to-one IPv4 address translation for this isolated lab only.

Not a general NAT: no fragments, IPv4 options, ICMP, or protocols other than
TCP/UDP. No allocation, port translation, connection tracking, or timeouts.
"""
import socket
import struct


def checksum(data):
    if len(data)&1: data+=b'\0'
    total=sum(struct.unpack('!'+str(len(data)//2)+'H',data))
    while total>>16: total=(total&0xffff)+(total>>16)
    return (~total)&0xffff


def replace_address(packet,old,new,source):
    data=bytearray(packet)
    if len(data)<20 or data[0]!=0x45 or struct.unpack('!H',data[2:4])[0]!=len(data):
        raise ValueError('unsupported IPv4 header')
    if struct.unpack('!H',data[6:8])[0]&0x3fff: raise ValueError('fragmented packets unsupported')
    proto=data[9]
    if proto==6:
        if len(data)<40 or (data[32]>>4)*4<20 or (data[32]>>4)*4>len(data)-20: raise ValueError('invalid TCP header')
        check_offset=36
    elif proto==17:
        if len(data)<28 or struct.unpack('!H',data[24:26])[0]!=len(data)-20: raise ValueError('invalid UDP header')
        check_offset=26
    else: raise ValueError('unsupported IP protocol')
    offset=12 if source else 16
    old_bytes=socket.inet_aton(old); new_bytes=socket.inet_aton(new)
    if data[offset:offset+4]!=old_bytes: raise ValueError('unexpected address')
    old_check=struct.unpack('!H',data[check_offset:check_offset+2])[0]
    if proto!=17 or old_check!=0:
        value=(~old_check)&0xffff
        for before,after in zip(struct.unpack('!HH',old_bytes),struct.unpack('!HH',new_bytes)):
            value+=((~before)&0xffff)+after
            value=(value&0xffff)+(value>>16)
        while value>>16: value=(value&0xffff)+(value>>16)
        updated=(~value)&0xffff
        if proto==17 and updated==0: updated=0xffff
        data[check_offset:check_offset+2]=struct.pack('!H',updated)
    data[offset:offset+4]=new_bytes
    data[10:12]=b'\0\0'; data[10:12]=struct.pack('!H',checksum(data[:20]))
    return bytes(data)
