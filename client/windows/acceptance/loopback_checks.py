"""Exercise the shipped Windows tools without routing traffic outside localhost."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
from threading import Thread


class TcpEcho(socketserver.StreamRequestHandler):
    def handle(self):
        size, = struct.unpack('!I', self.rfile.read(4))
        if size == 262144:
            self.wfile.write(socket.inet_aton(self.client_address[0]) + self.rfile.read(size))


class UdpEcho(socketserver.DatagramRequestHandler):
    def handle(self):
        self.wfile.write(socket.inet_aton(self.client_address[0]) + self.rfile.read())


def main(executables):
    address = ('127.0.0.1', 16000)
    with ExitStack() as stack:
        for cls, handler in ((socketserver.TCPServer, TcpEcho), (socketserver.UDPServer, UdpEcho)):
            server = stack.enter_context(cls(address, handler))
            Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        for exe in executables:
            subprocess.run([exe, address[0], address[0]], check=True, timeout=20)
            wrong = subprocess.run([exe, address[0], '127.0.0.2'], capture_output=True, text=True, timeout=20)
            if wrong.returncode != 1 or 'observed NAT address mismatch' not in wrong.stderr:
                raise RuntimeError('wrong expected source was not rejected')
            print('wrong expected source rejected', flush=True)

    with ExitStack() as stack:
        listeners = []
        targets = [('127.0.0.1', 16101, bytes([17, 4])), ('::1', 16102, bytes([17, 6])),
                   ('127.0.0.1', 53, bytes.fromhex('2a01010000010000000000000000060001'))]
        for host, port, payload in targets:
            af = socket.AF_INET6 if host == '::1' else socket.AF_INET
            sock = stack.enter_context(socket.socket(af, socket.SOCK_DGRAM))
            sock.bind((host, port))
            sock.settimeout(2)
            listeners.append((sock, port, payload))
        subprocess.run(['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
                        str(Path(__file__).with_name('canaries.ps1')), '-IPv4', '127.0.0.1',
                        '-IPv6', '::1', '-Dns', '127.0.0.1', '-Seconds', '1'], check=True, timeout=15)
        for sock, port, payload in listeners:
            if sock.recv(256) != payload:
                raise RuntimeError(f'unexpected canary on UDP {port}')
            print(f'loopback UDP {port}: payload verified')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exe', nargs='+', type=Path)
    main([p.resolve(strict=True) for p in parser.parse_args().exe])
