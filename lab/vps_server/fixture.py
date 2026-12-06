"""Disposable Linux test peer and echo service for the VPS acceptance test."""
import contextlib
import errno
import fcntl
import json
import os
import queue
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading


PORT = 16000
MTU = 1400
CLIENT = '10.253.240.2'
OTHER_SOURCE = '10.253.240.6'
READY = b'ROGUE-TUN-1\n'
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


@contextlib.contextmanager
def secure(identity='peer', name='rogue-server', timeout=5):
    ctx = ssl.create_default_context(cafile='/peer/ca.crt')
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if identity != 'none':
        ctx.load_cert_chain('/peer/' + identity + '.crt', '/peer/' + identity + '.key')
    with socket.create_connection((os.environ['SERVER'], 4433), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=name) as sock:
            yield sock


def rejected(identity, name='rogue-server', busy=False):
    try:
        with secure(identity, name, 1.5 if busy else 4) as sock:
            if exact(sock, len(READY)) == READY:
                raise AssertionError('unauthorized or duplicate session received readiness')
            raise AssertionError('unexpected TLS application response')
    except ssl.SSLCertVerificationError as exc:
        if name != 'wrong.invalid' or exc.verify_code != 62:
            raise
    except (EOFError, ssl.SSLError, ConnectionResetError, BrokenPipeError):
        if name == 'wrong.invalid':
            raise
    return True


def udp_query(target, payload, expected_source, source=None, deny=False):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.IPPROTO_IP, 10, 0)
        sock.settimeout(0.7 if deny else 5)
        if source:
            sock.bind((source, 0))
        sock.connect((target, PORT))
        sock.send(payload)
        try:
            data = sock.recv(65535)
        except socket.timeout:
            if deny:
                return
            raise
        if deny or data != socket.inet_aton(expected_source) + payload:
            raise AssertionError('unexpected UDP response or NAT source')


def ip(*args):
    subprocess.run(['ip', *args], check=True, timeout=5)


def icmp_echo(target):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
        sock.settimeout(4)
        sock.connect((target, 0))
        body = b'rogue-vps-acceptance'
        sock.send(struct.pack('!BBHHH', 8, 0, 0, 0, 1) + body)
        reply = sock.recv(256)
        if reply[:2] != b'\x00\x00' or reply[6:8] != b'\x00\x01' or reply[8:] != body:
            raise AssertionError('ICMP echo reply mismatch')


def check_mtu(target):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.IPPROTO_IP, 10, 2)  # IP_MTU_DISCOVER=IP_PMTUDISC_DO.
        sock.settimeout(4)
        sock.connect((target, PORT))
        body = b'm' * (MTU - 28)
        sock.send(body)
        if sock.recv(65535) != socket.inet_aton(os.environ['SERVER']) + body:
            raise AssertionError('boundary datagram was not echoed')
        try:
            sock.send(body + b'x')
        except OSError as exc:
            if exc.errno == errno.EMSGSIZE and sock.getsockopt(socket.IPPROTO_IP, 14) == MTU:
                return
            raise
        raise AssertionError('oversize DF datagram was accepted')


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


def workload(target, trap, results, denied_only, traffic_only):
    try:
        server = os.environ['SERVER']
        if denied_only:
            udp_query(target, b'denied-private', server, deny=True)
            results.put({'private_destination_denied': True})
            return
        with socket.create_connection((target, PORT), timeout=8) as conn:
            conn.sendall(struct.pack('!I', len(PAYLOAD)) + PAYLOAD)
            if exact(conn, len(PAYLOAD) + 4) != socket.inet_aton(server) + PAYLOAD:
                raise AssertionError('TCP payload or NAT source mismatch')
        for size in (1, 1200, 4000):
            udp_query(target, bytes([size % 251]) * size, server)
        if traffic_only:
            results.put({'tcp_echo_bytes': len(PAYLOAD), 'udp_echo_sizes': [1, 1200, 4000],
                         'egress_source': server})
            return
        icmp_echo(target)
        check_mtu(target)
        udp_query(trap, b'denied-destination', server, deny=True)
        udp_query(target, b'denied-source', server, source=OTHER_SOURCE, deny=True)
        duplicate_denied = rejected('peer', busy=True)
        udp_query(target, b'still-connected', server)
        results.put({'tcp_echo_bytes': len(PAYLOAD), 'udp_echo_sizes': [1, 1200, 4000],
                     'egress_source': server, 'duplicate_denied': duplicate_denied,
                     'icmp_echo': True, 'df_payload_maximum': MTU - 28, 'path_mtu': MTU})
    except Exception as exc:
        results.put(exc)


def exercise(target, trap, denied_only=False, traffic_only=False):
    results = queue.Queue()
    sent = set()
    with secure() as sock, test_tun(target, trap) as fd:
        if exact(sock, len(READY)) != READY:
            raise ValueError('server readiness mismatch')
        thread = threading.Thread(target=workload, args=(target, trap, results, denied_only, traffic_only),
                                  daemon=True)
        thread.start()
        while thread.is_alive():
            readable, _, _ = select.select([sock, fd], [], [], 0.1)
            if sock in readable or sock.pending():
                size, = struct.unpack('!H', exact(sock, 2))
                if not 20 <= size <= MTU or os.write(fd, exact(sock, size)) != size:
                    raise ValueError('invalid server frame')
            if fd in readable:
                packet = os.read(fd, 65535)
                sent.add((socket.inet_ntoa(packet[12:16]), socket.inet_ntoa(packet[16:20])))
                sock.sendall(struct.pack('!H', len(packet)) + packet)
        result = results.get_nowait()
        if isinstance(result, Exception):
            raise result
        expected = [(CLIENT, target)] if denied_only or traffic_only else [(CLIENT, target), (CLIENT, trap), (OTHER_SOURCE, target)]
        for pair in expected:
            if pair not in sent:
                raise AssertionError('test packet did not traverse client TUN: ' + str(pair))
        return result


def main(args):
    if args[0] == 'serve':
        serve(os.environ.get('ROGUE_ECHO_BIND', ''))
    elif args[0] == 'direct':
        for addr in args[1:]:
            udp_query(addr, b'direct-control', os.environ['PROBE'])
        return {'direct_udp_controls': args[1:]}
    elif args[0] == 'auth':
        return {'missing_client_certificate': rejected('none'), 'foreign_ca': rejected('foreign'),
                'unenrolled_same_ca': rejected('old'), 'wrong_name': rejected('peer', 'wrong.invalid')}
    elif args[0] == 'revoked':
        return {'revoked_peer_rejected': rejected('peer')}
    elif args[0] == 'exercise':
        return exercise(*args[1:])
    elif args[0] == 'traffic':
        return exercise(*args[1:], traffic_only=True)
    elif args[0] == 'default-private':
        return exercise(*args[1:], denied_only=True)
    elif args[0] == 'hold':
        with secure(timeout=20) as sock:
            if exact(sock, len(READY)) != READY:
                raise AssertionError('live session did not receive readiness')
            print('active', flush=True)
            try:
                if sock.recv(1):
                    raise AssertionError('unexpected traffic in idle session')
            except (ConnectionResetError, ssl.SSLEOFError):
                pass
        return {'active_session_closed': True}
    else:
        raise ValueError('unknown probe')


if __name__ == '__main__':
    print(json.dumps(main(sys.argv[1:])), flush=True)
