"""Disposable Linux test peer and echo service for the VPS acceptance test."""
import contextlib
import fcntl
import os
import socket
import struct
import subprocess
import sys
import threading


PORT = 16000
MTU = 1400
CLIENT = '10.253.240.2'
OTHER_SOURCE = '10.253.240.6'
PAYLOAD = bytes(range(256)) * 1024


def exact(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            raise EOFError('short read')
        data.extend(part)
    return bytes(data)


def udp_service(sock):
    while True:
        payload, address = sock.recvfrom(65535)
        if payload.startswith(b'denied-'):
            print('forbidden payload delivered: ' + payload.decode('ascii'), flush=True)
        sock.sendto(socket.inet_aton(address[0]) + payload, address)


def serve(bind_address=''):
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((bind_address, PORT))
        tcp.listen(4)
        udp.setsockopt(socket.IPPROTO_IP, 10, 0)  # Linux IP_MTU_DISCOVER: allow fragmentation.
        udp.bind((bind_address, PORT))
        threading.Thread(target=udp_service, args=(udp,), daemon=True).start()
        print('echo listening', flush=True)
        while True:
            conn, address = tcp.accept()
            with conn:
                conn.settimeout(6)
                try:
                    size, = struct.unpack('!I', exact(conn, 4))
                    if size <= len(PAYLOAD):
                        conn.sendall(socket.inet_aton(address[0]) + exact(conn, size))
                except (OSError, EOFError):
                    pass


def ip(*args):
    subprocess.run(['ip', *args], check=True, timeout=5)


@contextlib.contextmanager
def test_tun(target, trap):
    fd = os.open('/dev/net/tun', os.O_RDWR)
    try:
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH', b'vpntest0', 0x1001))
        ip('addr', 'add', CLIENT + '/30', 'dev', 'vpntest0')
        ip('addr', 'add', OTHER_SOURCE + '/32', 'dev', 'vpntest0')
        ip('link', 'set', 'dev', 'vpntest0', 'mtu', str(MTU), 'up')
        for address in (target, trap):
            ip('route', 'add', address + '/32', 'dev', 'vpntest0', 'src', CLIENT)
        yield fd
    finally:
        os.close(fd)


if __name__ == '__main__' and sys.argv[1:] == ['serve']:
    serve(os.environ.get('ROGUE_ECHO_BIND', ''))
