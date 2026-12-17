"""A short-lived Packet Monitor worker. Only this process may require Windows UAC.

The parent owns a single local named pipe. No shell, pickle, file writes, general RPC,
outbound network requests or elevated application probes in the worker.
"""
from contextlib import closing
import ctypes as c
from dataclasses import dataclass, field
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import threading

if __name__ == '__main__' and not getattr(sys, 'frozen', False):
    here = Path(__file__).resolve().parent
    sys.path[:0] = [str(here), str(here.parent / 'state/observer-build/deps')]

import pktmon
import sensor
from traffic_detection.hello import display_name


class SensorPipe:
    """Local byte stream independent of the interface being recreated by Betty."""

    def __init__(self, handle):
        self.handle = handle
        self.timeout = 12

    @staticmethod
    def name(nonce):
        if len(nonce) != 32 or any(ch not in '0123456789abcdef' for ch in nonce):
            raise ValueError('sensor name')
        return r'\\.\pipe\RogueObserver-' + nonce

    @classmethod
    def server(cls, nonce):
        import _winapi as win
        flags = win.PIPE_ACCESS_DUPLEX | win.FILE_FLAG_OVERLAPPED | win.FILE_FLAG_FIRST_PIPE_INSTANCE
        return cls(win.CreateNamedPipe(cls.name(nonce), flags, 8, 1, 65536, 65536, 0, 0))  # reject remote

    @classmethod
    def client(cls, nonce):
        import _winapi as win
        # SQOS_PRESENT | SECURITY_IDENTIFICATION: an elevated writer must
        # never grant impersonation to the process which owns the pipe.
        return cls(win.CreateFile(cls.name(nonce), win.GENERIC_READ | win.GENERIC_WRITE, 0, 0,
                                  win.OPEN_EXISTING, win.FILE_FLAG_OVERLAPPED | 0x110000, 0))

    def finish(self, op, status, seconds):
        import _winapi as win
        if status == win.ERROR_IO_PENDING:
            if win.WaitForSingleObject(op.event, int(1000*seconds)) != win.WAIT_OBJECT_0:
                op.cancel()
                op.GetOverlappedResult(True)
                raise TimeoutError('sensor pipe')
        n, err = op.GetOverlappedResult(True)
        if err:
            raise OSError('sensor pipe')
        return n

    def accept(self):
        import _winapi as win
        self.finish(win.ConnectNamedPipe(self.handle, overlapped=True), win.ERROR_IO_PENDING, 15)

    def recv(self, size, timeout=None):
        import _winapi as win
        op, status = win.ReadFile(self.handle, min(size, 65536), overlapped=True)
        self.finish(op, status, self.timeout if timeout is None else timeout)
        return op.getbuffer()

    def sendall(self, data, timeout=10):
        import _winapi as win
        if self.finish(*win.WriteFile(self.handle, data, overlapped=True), timeout) != len(data):
            raise ConnectionError

    def close(self):
        import _winapi as win
        win.CloseHandle(self.handle)


def send(sock, obj):
    data = json.dumps(obj, separators=(',', ':'), allow_nan=False).encode()
    sock.sendall(struct.pack('!I', len(data)) + data)


def read(sock, size):
    buf = bytearray()
    while len(buf) < size:
        data = sock.recv(size - len(buf))
        if not data:
            raise ConnectionError
        buf.extend(data)
    return bytes(buf)


def message(sock, limit=8 << 20):
    size, = struct.unpack('!I', read(sock, 4))
    if not 0 < size <= limit:
        raise ValueError('frame')
    return json.loads(read(sock, size))


def valid_peers(peers, gateway):
    if not isinstance(peers, list) or not 1 <= len(peers) <= 3:
        return False
    try:
        return (all(isinstance(p, str) and ipaddress.IPv4Address(p).is_global
                    and not ipaddress.IPv4Address(p).is_multicast for p in peers)
                and len(set(peers)) == len(peers) and gateway not in peers)
    except ValueError:
        return False


def worker(nonce, token):
    # The only recipient is the local caller. Do not send IPs back.
    with closing(SensorPipe.client(nonce)) as sock:
        sock.sendall(bytes.fromhex(token))
        local, peer, tcp_port, duration, old, reveal, control = message(sock, 4096)
        if duration not in (5, 120, 600, 1800) or not peer:
            return
        socket.inet_pton(socket.AF_INET, peer)
        socket.inet_pton(socket.AF_INET, local)
        if tcp_port is not None and not 1 <= tcp_port <= 65535:
            return
        paired = isinstance(control, list)
        if (not isinstance(old, list) or len(old) > 512 or type(reveal) is not bool
                or any(type(p) is not int or not 1 <= p <= 65535 for p in old)
                or (old and not tcp_port) or (reveal and not old)
                or (paired and (not old or reveal or duration != 120 or not valid_peers(control, peer)))
                or (not paired and (type(control) is not bool or (control and (old or reveal or tcp_port != 443))))):
            return
        stop = threading.Event()
        switch = threading.Event()

        def watch():
            try:
                signal = sock.recv(1, duration + (110 if old else 20))
                if paired and signal == b'\x01':
                    switch.set()
                    sock.recv(1, 90)
            except OSError:
                pass
            finally:
                stop.set()

        def emit(kind, data):
            if kind == 'tick':
                send(sock, ('pulse', None))
                return
            if kind in ('ready', 'final') or (kind == 'names' and reveal) or (kind == 'links' and (old or control)):
                send(sock, (kind, data))

        try:
            name = pktmon.interface_identity(local)[0]
            if pktmon.adapter_kind(name) != 'physical':
                raise ValueError('adapter')
            threading.Thread(target=watch, daemon=True).start()
            if paired:
                from trial_pair_sensor import collect
                collect(local, control, peer, tcp_port, old, stop, switch, lambda k, v: send(sock, (k, v)))
            else:
                sensor.collect(local, peer, stop, emit, adapter_name=name, purpose='gateway',
                               tcp_port=tcp_port, prefix=2048, previous_ports=old, reveal=reveal,
                               link_ports=bool(old or control))
            send(sock, ('closed', None))
        except Exception as exc:
            code = ('access_denied' if '80070005' in str(exc) else
                    'adapter' if isinstance(exc, ValueError) else 'packet_monitor')
            send(sock, ('failed', code))


def launch(nonce, token, elevate):
    args = ([sys.executable, '_sensor'] if getattr(sys, 'frozen', False) else
            [sys.executable, '-I', '-B', str(Path(__file__).resolve())])
    args += [nonce, token]
    if not elevate:
        return subprocess.Popen(args, creationflags=subprocess.CREATE_NO_WINDOW)
    shell = c.WinDLL('shell32.dll', winmode=0x800)
    run = shell.ShellExecuteW
    run.restype = c.c_ssize_t
    run.argtypes = [c.c_void_p, c.c_wchar_p, c.c_wchar_p, c.c_wchar_p, c.c_wchar_p, c.c_int]
    status = run(None, 'runas', args[0], subprocess.list2cmdline(args[1:]), None, 0)
    if status <= 32:
        raise PermissionError('uac_declined')


@dataclass
class ControlCapture:
    windows: list = field(default_factory=list)
    links: dict = field(default_factory=dict, repr=False)


def read_links(data):
    return {n: p for n, p in data if type(n) is int and n > 0 and type(p) is int and 0 < p <= 65535}


class Capture:
    def __init__(self):
        self.windows = []
        self.reason = None
        self.sock = self.thread = self.proc = None
        self.stopping = False
        self.epoch = None
        self.names = {}
        self.links = {}
        self.reveal = False
        self.direct = []
        self.opening_ready = threading.Event()

    def ready(self):
        return bool(self.epoch and self.thread and self.thread.is_alive()
                    and not self.reason and not self.stopping)

    def start(self, target, duration, mode='auto', uac=True, *, reconnect=False, reveal=False, control=False,
              browser_peers=None):
        if browser_peers is not None:
            if (not reconnect or control or reveal or duration != 120
                    or not valid_peers(browser_peers, target.peer)):
                raise ValueError('Некорректный набор адресов для совмещённого захвата.')
            control = browser_peers
            self.direct = [ControlCapture() for _ in browser_peers]
        if mode == 'counters':
            self.reason = 'counters_requested'
            return
        if not target.peer:
            self.reason = 'unknown_gateway'
            return
        elevate = not c.windll.shell32.IsUserAnAdmin()
        if elevate and not uac:
            self.reason = 'needs_admin'
            return
        try:
            nonce = secrets.token_hex(16)
            token = secrets.token_bytes(32)
            self.sock = SensorPipe.server(nonce)
            self.proc = launch(nonce, token.hex(), elevate)
            self.sock.accept()
            if not secrets.compare_digest(read(self.sock, len(token)), token):
                raise ValueError('sensor identity')
            old = sorted(target.verify()) if reconnect else []
            if reconnect and not 1 <= len(old) <= 512:
                raise ValueError('gateway connections')
            self.reveal = bool(reconnect and reveal)
            send(self.sock, (target.local, target.peer, target.port, duration, old, self.reveal, control))
            kind, data = message(self.sock)
            if kind != 'ready':
                self.reason = data if kind == 'failed' else 'not_ready'
                self.stop()
                return
            self.epoch = float(data)  # Sensor wall clock minus system monotonic time.
            self.sock.timeout = 20
            self.thread = threading.Thread(target=self.receive, daemon=True)
            self.thread.start()
        except (OSError, ValueError, EOFError) as exc:
            self.reason = 'uac_declined' if isinstance(exc, PermissionError) else 'start_failed'
            self.stop()

    def begin_opening(self):
        """One short handshake. Never let a sensor error prevent VPN restoration."""
        if not self.direct or not self.ready() or self.opening_ready.is_set():
            return False
        self.sock.sendall(b'\x01', timeout=.25)
        return self.opening_ready.wait(.75) and self.ready()

    def receive(self):
        try:
            while True:
                kind, data = message(self.sock)
                if kind == 'pulse':
                    continue
                if kind == 'opening_ready' and self.direct:
                    self.opening_ready.set()
                    continue
                if kind == 'direct' and self.direct:
                    slot, links, window = data
                    if (type(slot) is not int or not 0 <= slot < len(self.direct) or self.direct[slot].windows
                            or window.get('schema') != 'observer-window-v1'):
                        raise ValueError('invalid browser slot')
                    self.direct[slot].windows.append(window)
                    self.direct[slot].links.update(read_links(links))
                    continue
                if kind == 'closed' and self.stopping:
                    return
                if kind == 'failed':
                    self.reason = data
                    return
                if kind == 'names' and self.reveal and self.stopping:
                    self.names = {int(k): v for k, v in data.items() if display_name(v)}
                    continue
                if kind == 'links':
                    self.links.update(read_links(data))
                    continue
                if kind != 'final' or data.get('schema') != 'observer-window-v1':
                    raise ValueError('invalid sensor')
                self.windows.append(data)
        except TimeoutError:
            self.reason = 'sensor_timeout'
        except (OSError, ValueError, TypeError, AttributeError):
            self.reason = 'stream_lost'

    def stop(self):
        self.stopping = True
        if self.sock:
            if self.thread:
                try:
                    self.sock.sendall(b'\x00')
                except OSError:
                    pass
                self.thread.join(8)
                if self.thread.is_alive():
                    self.reason = 'stop_timeout'
            self.sock.close()
            self.sock = None
        if self.proc:
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.reason = 'stop_timeout'
        if self.direct and any(not item.windows for item in self.direct) and not self.reason:
            self.reason = 'missing_controls'


if __name__ == '__main__':
    worker(*sys.argv[1:])
