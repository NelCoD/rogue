import ctypes
import fcntl
import ipaddress
import socket
import struct

PRIVATE = tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))


def private_address(value):
    address = ipaddress.ip_address(value)
    if address.version != 4 or not any(address in n for n in PRIVATE):
        raise ValueError('only private IPv4 lab endpoints are supported')
    return address.packed


def find_interface(local_ip):
    expected = private_address(local_ip)
    matches = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for _, name in socket.if_nameindex():
            try:
                data = fcntl.ioctl(probe.fileno(), 0x8915, struct.pack('256s', name.encode()[:15]))
                if data[20:24] == expected:
                    matches.append(name)
            except OSError:
                continue
    if len(matches) != 1:
        raise ValueError('local IP must identify exactly one interface')
    return matches[0]


def read_offloads(interface):
    """Read the observed interface's legacy ethtool flags without modifying it."""
    result = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for name, command in (('gro', 0x2b), ('gso', 0x23), ('tso', 0x1e)):
            value = (ctypes.c_uint32 * 2)(command, 0)
            request = bytearray(struct.pack('16sP', interface.encode()[:15], ctypes.addressof(value)) + b'\0'*16)
            try:
                fcntl.ioctl(probe.fileno(), 0x8946, request, True)
                result[name] = bool(value[1])
            except OSError:
                result[name] = None
    return result
