"""Rogue IPv4 gateway. Run inside its own Linux network namespace."""

import asyncio
import fcntl
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess

CONFIG = Path('/etc/rogue')
INTERFACE = 'rogue0'
PEER = '10.253.240.2'
PEER_BYTES = socket.inet_aton(PEER)
TUN_NETWORK = ipaddress.IPv4Network('10.253.240.0/30')
MTU = 1400
# Eight length-prefixed MTU-sized packets fit in one 16 KiB TLS plaintext record.
MAX_PACKETS_PER_WRITE = 8
HELLO = b'ROGUE-TUN-1\n'
PRIVATE = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
# Non-public and special-use ranges, in addition to the three RFC1918 ranges.
SPECIAL = ('0.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
           '192.0.0.0/24', '192.0.2.0/24', '192.31.196.0/24', '192.52.193.0/24',
           '192.88.99.0/24', '192.175.48.0/24', '198.18.0.0/15', '198.51.100.0/24',
           '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4')


def load_pin(path):
    try:
        value = path.read_text(encoding='ascii').strip()
    except FileNotFoundError:
        return None
    if not value:
        return None
    if not re.fullmatch('[a-fA-F0-9]{64}', value):
        raise ValueError(f'{path} must contain one SHA-256 certificate fingerprint in hex')
    return bytes.fromhex(value)


def tls_context(directory):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.num_tickets = 0
    context.load_verify_locations(cafile=directory / 'ca.crt')
    context.load_cert_chain(directory / 'server.crt', directory / 'server.key')
    return context


def nft_rules(allowed, excluded, gateways):
    private_exception = ''
    if allowed:
        network = ipaddress.IPv4Network(allowed)
        if not any(network.subnet_of(private) for private in PRIVATE):
            raise ValueError('ROGUE_ALLOWED_NETWORK must be a single RFC1918 network')
        private_exception = f'ip daddr {network} accept'
    exclusions = [ipaddress.IPv4Network(value.strip()) for value in excluded.split(',')] if excluded else []
    protected = set(ipaddress.collapse_addresses([
        *map(ipaddress.IPv4Network, SPECIAL), TUN_NETWORK, *exclusions,
        *(ipaddress.IPv4Network((address, 32)) for address in gateways),
    ]))
    # Rules are confined to this namespace's new TUN. Reinstall our own table
    # atomically on restart, retaining any tables owned by the container runtime.
    return f'''
add table ip rogue_gateway
delete table ip rogue_gateway
table ip rogue_gateway {{
    chain input {{
        type filter hook input priority filter; policy accept;
        iifname "{INTERFACE}" drop
    }}
    chain from_peer {{
        ip saddr != {PEER} drop
        oifname != "eth0" drop
        fib daddr type != unicast drop
        ip daddr {{ {', '.join(map(str, sorted(protected)))} }} drop
        ct state invalid drop
        ip protocol != {{ tcp, udp, icmp }} drop
        {private_exception}
        ip daddr {{ {', '.join(map(str, PRIVATE))} }} drop
        accept
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{INTERFACE}" jump from_peer
        iifname "eth0" oifname "{INTERFACE}" ip daddr {PEER} ct state established,related accept
        oifname "{INTERFACE}" drop
        ip daddr {PEER} drop
    }}
    chain postrouting_v4 {{
        type nat hook postrouting priority srcnat; policy accept;
        iifname "{INTERFACE}" oifname "eth0" ip saddr {PEER} masquerade
    }}
}}
'''


def install_firewall():
    if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
        raise RuntimeError('net.ipv4.ip_forward must be 1 in the server network namespace')
    subprocess.run(['ip', 'link', 'show', 'dev', 'eth0'], stdout=subprocess.DEVNULL, check=True)
    routes = subprocess.check_output(['ip', '-4', 'route', 'show', 'default'], text=True)
    gateways = [ipaddress.IPv4Address(addr) for addr in re.findall(r'\bvia ([0-9.]+)', routes)]
    rules = nft_rules(os.getenv('ROGUE_ALLOWED_NETWORK'), os.getenv('ROGUE_BLOCKED_NETWORKS'), gateways)
    subprocess.run(['nft', '-f', '-'], input=rules, text=True, check=True, timeout=10)


def open_tun():
    fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
    try:
        # TUNSETIFF: IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL. Closing the last fd
        # removes the interface, its address, routes, and unread packets.
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH', INTERFACE.encode(), 0x9001))
        subprocess.run(['ip', 'addr', 'add', '10.253.240.1/30', 'dev', INTERFACE], check=True, timeout=5)
        subprocess.run(['ip', 'link', 'set', 'dev', INTERFACE, 'mtu', str(MTU), 'up'], check=True, timeout=5)
        return fd
    except BaseException:
        os.close(fd)
        raise


def clear_peer_flows():
    # conntrack returns 1 for an empty selection as well as some failures.
    # Check the result independently before allowing a new TUN to receive
    # replies associated with a previous session.
    result = subprocess.run(['conntrack', '-D', '-f', 'ipv4', '--orig-src', PEER],
                            capture_output=True, check=False, timeout=5)
    if result.returncode not in (0, 1):
        raise RuntimeError('failed to delete peer conntrack entries')
    remaining = subprocess.check_output(['conntrack', '-L', '-f', 'ipv4', '--orig-src', PEER],
                                        stderr=subprocess.PIPE, timeout=5)
    if remaining.strip():
        raise RuntimeError('peer conntrack entries remain after deletion')


def valid_packet(data, from_peer):
    # Fixed IPv4 header only. Reject options (including source routes) and
    # mismatched lengths before the kernel receives a packet from the wire.
    if len(data) < 20 or len(data) > MTU or data[0] != 0x45 or data[9] not in (1, 6, 17):
        return False
    if int.from_bytes(data[2:4], 'big') != len(data):
        return False
    address = data[12:16] if from_peer else data[16:20]
    return address == PEER_BYTES


async def wait_fd(fd, readable):
    loop = asyncio.get_running_loop()
    ready = loop.create_future()
    register = loop.add_reader if readable else loop.add_writer
    remove = loop.remove_reader if readable else loop.remove_writer
    def wake():
        if not ready.done():
            ready.set_result(None)

    register(fd, wake)
    try:
        await ready
    finally:
        remove(fd)


class DatagramChannel:
    """One invitation per admitted session, bound to its primary channel."""
    def __init__(self):
        self.token = None
        self.offered = asyncio.Event()
        self.ready = asyncio.Event()
        self.stopped = asyncio.Event()
        self.writable = asyncio.Lock()
        self.queues = [asyncio.Queue(64), asyncio.Queue(64)]
        self.drops = [0, 0]
        self.reader = self.writer = None
        self.saw_udp = False

    def offer(self, token):
        if self.offered.is_set() or self.saw_udp or len(token) != 32:
            raise ValueError('invalid datagram invitation')
        self.token = token
        self.offered.set()

    async def attach(self, reader, writer):
        # The primary packet may be retransmitted after the second handshake.
        # Keep this wait bounded, and never match against a later session.
        async with asyncio.timeout(10):
            proof = await reader.readexactly(32)
            await self.offered.wait()
        if self.stopped.is_set() or self.token is None or not hmac.compare_digest(self.token, proof):
            return
        self.token = None
        self.reader, self.writer = reader, writer
        writer.write(b'ROGUE-UDP-1\n')
        self.ready.set()
        print('paired', flush=True)
        await self.stopped.wait()

    async def run(self, fd, primary):
        await self.offered.wait()
        async with asyncio.timeout(15):
            await self.ready.wait()
        await supervise(receive_packets(self.reader, fd, self, udp=True),
                        self.flush(self.queues[0], primary), self.flush(self.queues[1], self.writer))

    async def flush(self, queue, writer):
        while True:
            writer.write(await queue.get())
            async with asyncio.timeout(30):
                await writer.drain()

    def enqueue(self, lane, frames):
        if frames:
            try:
                self.queues[lane].put_nowait(frames)
            except asyncio.QueueFull:
                # Bounded like a TUN ring. A congested stream must not hold
                # the only TUN reader while another stream has capacity.
                self.drops[lane] += 1
                if self.drops[lane] == 1:
                    print('channel_queue_full', lane, flush=True)

    def close(self):
        self.token = None
        self.stopped.set()
        self.offered.set()
        if self.writer:
            self.writer.transport.abort()
            print('channel_batch_drops', *self.drops, flush=True)


async def receive_packets(reader, fd, pair=None, udp=False):
    while True:
        first = await reader.readexactly(1)
        # Idle tunnels have no application heartbeat. Once a frame starts,
        # require the rest promptly so a stalled partial frame releases the slot.
        async with asyncio.timeout(30):
            length = int.from_bytes(first + await reader.readexactly(1), 'big')
            if length == 0 and pair and not udp:
                pair.offer(await reader.readexactly(32))
                continue
            if not 20 <= length <= MTU:
                raise ValueError('invalid tunnel frame length')
            data = await reader.readexactly(length)
        if valid_packet(data, from_peer=True):
            if pair:
                if ((udp and data[9] != 17) or
                        (not udp and data[9] == 17 and pair.offered.is_set())):
                    raise ValueError('packet on wrong channel')
                if data[9] == 17:
                    pair.saw_udp = True
            while True:
                try:
                    if os.write(fd, data) != length:
                        raise OSError('incomplete TUN write')
                    break
                except BlockingIOError:
                    if pair:
                        # asyncio allows only one writer callback per descriptor.
                        async with pair.writable:
                            await wait_fd(fd, readable=False)
                    else:
                        await wait_fd(fd, readable=False)


async def send_packets(fd, writer, pair=None):
    while True:
        # Yield between batches even with an always-readable TUN and a fast peer.
        await wait_fd(fd, readable=True)
        frames = bytearray()
        separate = pair is not None and pair.ready.is_set()
        datagrams = bytearray() if separate else None
        for _ in range(MAX_PACKETS_PER_WRITE):
            try:
                # The TUN is nonblocking. Flush a lone packet as soon as its
                # queue is empty, without a timer or a wait for another packet.
                data = os.read(fd, 65535)
            except BlockingIOError:
                break
            if valid_packet(data, from_peer=False):
                out = datagrams if separate and data[9] == 17 else frames
                out.extend(struct.pack('!H', len(data)))
                out.extend(data)
        if separate:
            pair.enqueue(0, frames)
            pair.enqueue(1, datagrams)
        elif frames:
            writer.write(frames)
            async with asyncio.timeout(30):
                await writer.drain()


async def supervise(*coroutines):
    tasks = [asyncio.create_task(c) for c in coroutines]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def relay(reader, writer, fd, pair=None):
    tasks = [send_packets(fd, writer, pair), receive_packets(reader, fd, pair)]
    if pair:
        tasks.append(pair.run(fd, writer))
    await supervise(*tasks)


class Gateway:
    def __init__(self, context, pin):
        self.context = context
        self.pin = pin
        self.active = False
        self.allow_separate_udp = os.getenv('ROGUE_ALLOW_SEPARATE_UDP') == '1'
        self.pair = None
        self.slots = asyncio.Semaphore(8)
        self.tasks = set()

    async def connection(self, raw):
        transport = None
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 15)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
            loop = asyncio.get_running_loop()
            reader = asyncio.StreamReader(limit=32 * 1024)
            protocol = asyncio.StreamReaderProtocol(reader)
            transport, _ = await loop.connect_accepted_socket(lambda: protocol, raw, ssl=self.context,
                                                               ssl_handshake_timeout=5)
            certificate = transport.get_extra_info('ssl_object').getpeercert(binary_form=True)
            if not self.pin or not hmac.compare_digest(self.pin, hashlib.sha256(certificate).digest()):
                return
            if self.active:
                if self.pair is not None and not self.pair.ready.is_set():
                    await self.pair.attach(reader, asyncio.StreamWriter(transport, protocol, reader, loop))
                return
            try:
                clear_peer_flows()
                fd = open_tun()
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                print(f'gateway_setup_failed: {exc}', flush=True)
                return
            self.active = True
            try:
                if self.allow_separate_udp:
                    self.pair = DatagramChannel()
                writer = asyncio.StreamWriter(transport, protocol, reader, loop)
                writer.write(HELLO)
                await writer.drain()
                print('authenticated', flush=True)
                await relay(reader, writer, fd, self.pair)
            finally:
                if self.pair is not None:
                    self.pair.close()
                    self.pair = None
                os.close(fd)
                self.active = False
                try:
                    clear_peer_flows()
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    print(f'gateway_cleanup_failed: {exc}', flush=True)
                print('disconnected', flush=True)
        except (OSError, EOFError, ValueError):
            # Authentication failures and incomplete or invalid records terminate
            # only this connection. Never log payloads, certs or remote IPs.
            pass
        finally:
            if transport is not None:
                transport.abort()
            else:
                raw.close()
            self.slots.release()

    async def serve(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('0.0.0.0', 4433))
            listener.listen(32)
            listener.setblocking(False)
            print('listening', flush=True)
            while True:
                await self.slots.acquire()
                raw, _ = await asyncio.get_running_loop().sock_accept(listener)
                task = asyncio.create_task(self.connection(raw))
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)


def main():
    context = tls_context(CONFIG)
    pin = load_pin(CONFIG / 'peer.sha256')
    install_firewall()
    clear_peer_flows()
    os.close(open_tun())  # Fail startup immediately for inaccessible or conflicting TUN.
    asyncio.run(Gateway(context, pin).serve())


if __name__ == '__main__':
    main()
