"""Verify UDP segmentation offload independently of the legacy GSO flag."""
import ctypes
import fcntl
import socket
import struct


def disable_udp_segmentation(interface):
    # Linux ethtool.h, ioctl SIOCETHTOOL. All parameters and responses are
    # local to this network namespace. Only change tx-udp-segmentation.
    def ioctl(buf):
        array = (ctypes.c_char * len(buf)).from_buffer(buf)
        req = bytearray(struct.pack('16sP', interface.encode(), ctypes.addressof(array)) + bytes(16))
        with socket.socket() as s:
            fcntl.ioctl(s.fileno(), 0x8946, req, True)
        return buf

    ss_features = 4
    info = ioctl(bytearray(struct.pack('=IIQI', 0x37, 0, 1 << ss_features, 0)))
    count, = struct.unpack_from('=I', info, 16)
    if not 0 < count < 4096:
        raise RuntimeError('invalid ethtool feature count')
    names = ioctl(bytearray(struct.pack('=III', 0x1b, ss_features, count)) + bytearray(count * 32))
    features = [names[i:i+32].split(b'\0')[0] for i in range(12, len(names), 32)]
    group, bit = divmod(features.index(b'tx-udp-segmentation'), 32)
    words = (count + 31) // 32

    def enabled():
        data = ioctl(bytearray(struct.pack('=II', 0x3a, words)) + bytearray(16 * words))
        active, = struct.unpack_from('=I', data, 8 + 16 * group + 8)
        return bool(active & (1 << bit))

    before = enabled()
    if before:
        change = bytearray(struct.pack('=II', 0x3b, words)) + bytearray(8 * words)
        struct.pack_into('=II', change, 8 + 8 * group, 1 << bit, 0)
        ioctl(change)
    if enabled():
        raise RuntimeError('UDP segmentation remains enabled')
    return {'before': before, 'after': False}
