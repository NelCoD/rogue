#!/usr/bin/env python3
"""Read or temporarily set selected offloads on a private lab interface."""
import ctypes
import fcntl
import json
import socket
import struct
import sys

sys.path.insert(0,'/work')
import packet_capture


def set_flag(interface,command,value):
    data=(ctypes.c_uint32*2)(command,int(value))
    request=bytearray(struct.pack('16sP',interface.encode()[:15],ctypes.addressof(data))+b'\0'*16)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        fcntl.ioctl(sock.fileno(),0x8946,request,True)


def main():
    local_ip=sys.argv[1]; mode=sys.argv[2]
    interface=packet_capture.find_interface(local_ip)
    before=packet_capture.read_offloads(interface)
    if mode=='get':
        print(json.dumps({'interface':interface,'state':before})); return
    target={key:False for key in before} if mode=='off' else json.loads(sys.argv[3])
    errors={}
    for key,command in (('tso',0x1f),('gso',0x24),('gro',0x2c)):
        if target.get(key) is None or before.get(key)==target.get(key): continue
        try: set_flag(interface,command,target[key])
        except OSError as exc: errors[key]=exc.errno
    after=packet_capture.read_offloads(interface)
    print(json.dumps({'interface':interface,'before':before,'after':after,'target':target,'errors':errors,
                      'matched':after==target}))


if __name__=='__main__': main()
