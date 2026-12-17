"""Finite, deterministic VPN workload. Only synthetic requests to fixed public services."""
import asyncio
from dataclasses import dataclass
from functools import lru_cache
import ipaddress
import secrets
import socket
import ssl
import time

from trial_network import RouteError

DURATIONS = {'short': 120, 'extended': 600, 'max': 1800}
VERSION = 2
LONG_VERSION = 3
SPEED = 'speed.cloudflare.com'
SITES = ('www.python.org', 'www.debian.org', 'www.iana.org', 'www.cloudflare.com')
K = 1024
MAX_REPLY = 256 * K


@dataclass(frozen=True)
class Job:
    at: float
    name: str
    protocol: str
    host: str = SPEED
    download: int = 0
    upload: int = 0
    count: int = 1
    spacing: float = 0
    timeout: float = 10

    @property
    def path(self):
        if self.host == 'www.debian.org':
            return '/'
        if self.host != SPEED:
            return '/robots.txt'
        return '/__up' if self.upload else '/__down?bytes=' + str(self.download)

    @property
    def limit(self):
        return self.download if self.host == SPEED and not self.upload else MAX_REPLY


def profile_version(profile):
    """Only profiles with a periodic session changed their plan."""
    return LONG_VERSION if profile in ('extended','max') else VERSION


def plan(profile):
    """Two-minute cycles with a common reference and varying demand. No catch-up bursts."""
    seconds = DURATIONS[profile]
    jobs = []
    for cycle in range(seconds // 120):
        start = cycle * 120
        size = (2048, 4096, 1024, 4096, 512)[cycle % 5] * K
        jobs.extend((
            Job(start + 3, 'dns', 'dns', SITES[cycle % 3], timeout=4),
            Job(start + 6, 'web', 'http1', SITES[cycle % 3]),
            Job(start + 10, 'web', 'h2', SITES[3]),
            Job(start + 14, 'small', 'http1', download=4*K),
            Job(start + 19, 'medium', 'http1', download=32*K),
            Job(start + 25, 'quic', 'h3', SITES[3]),
            Job(start + 30, 'control', 'h2', SITES[3]),
            *(Job(start + 35 + 4*i, 'stream', 'http1', download=256*K) for i in range(4)),
            Job(start + 42, 'parallel', 'h2', SITES[3], count=3),
            Job(start + 58, 'upload', 'http1', upload=(256 if not cycle % 2 else 512)*K, timeout=15),
            Job(start + 68, 'bulk', 'http1', download=size, timeout=23),
            Job(start + 68.2, 'loaded', 'http1', download=4*K),
            Job(start + 85, 'tls12', 'http1', SITES[0]),
            Job(start + 92, 'resume', 'h2', SITES[3], count=2, spacing=12, timeout=22),
            Job(start + 108, 'recover', 'http1', download=4*K),
        ))
        if cycle:
            jobs.extend((
                Job(start + 12, 'parallel_web', 'http1', SITES[(cycle + 2) % 3]),
                Job(start + 47.1, 'quic_loaded', 'h3', SITES[0]),
                Job(start + 68.1, 'duplex', 'http1', upload=64*K),
                Job(start + 99, 'dns_tcp', 'dns_tcp', SPEED, timeout=5),
            ))
        if cycle >= 5:
            jobs.extend((
                Job(start + 21, 'bulk_http1', 'http1', download=512*K, timeout=17),
                Job(start + 58.1, 'quic_upload_control', 'h3', SITES[3]),
                Job(start + 68.3, 'parallel_loaded', 'h2', SITES[0], count=4),
            ))
    if seconds > 120:
        # A start at 8 s aligned every 20 s request with the loaded and
        # recovery probes. Keep all three at least 6.8 s away in the plan.
        # The report still checks observed intervals, including setup drift.
        jobs.append(Job(1.2, 'interactive', 'h2', SITES[3], count=seconds // 20,
                        spacing=20, timeout=seconds - 10))
    return sorted(jobs, key=lambda x: x.at)


class ProbeError(Exception):
    pass


def now():
    return time.monotonic()


def elapsed(start):
    return round((now() - start) * 1000, 2)


@lru_cache(maxsize=3)
def context(h2, tls12):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(['h2' if h2 else 'http/1.1'])
    return ctx


async def resolve(target, host, tcp=False):
    import dns.message
    import dns.rdatatype
    loop = asyncio.get_running_loop()
    q = dns.message.make_query(host + '.', 'A', id=secrets.randbits(16))
    msg = q.to_wire()
    with target.bind(target.dns, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        await loop.sock_connect(sock, (target.dns, 53))
        if tcp:
            reader, writer = await asyncio.open_connection(sock=sock)
            try:
                writer.write(len(msg).to_bytes(2, 'big') + msg)
                size = int.from_bytes(await reader.readexactly(2), 'big')
                data = await reader.readexactly(size)
            finally:
                writer.close()
        else:
            await loop.sock_sendall(sock, msg)
            data = await loop.sock_recv(sock, 4096)
    answer = dns.message.from_wire(data)
    if not q.is_response(answer) or answer.rcode() or answer.flags & dns.flags.TC:
        raise ProbeError('dns_response')
    result = answer.resolve_chaining().answer
    for a in result or ():
        if a.rdtype == dns.rdatatype.A:
            ip = ipaddress.IPv4Address(a.address)
            if ip.is_global and not ip.is_multicast:
                return a.address
    raise ProbeError('dns_no_public_a')


def headers(event, code, sent):
    event['status'] = int(code)
    arrived = now()
    event.setdefault('headers_at', round(arrived - event['_start'], 6))
    event.setdefault('ttfb_ms', round((arrived - sent) * 1000, 2))
    if event['status'] != 200:
        raise ProbeError('http_status')
    event['stage'] = 'body'


def body(job, event, count):
    event['received'] += count
    if event['received'] > job.limit * job.count:
        raise ProbeError('body_limit')


async def http1(job, event, reader, writer):
    import h11
    conn = h11.Connection(h11.CLIENT)
    method = 'POST' if job.upload else 'GET'
    fields = [('Host', job.host), ('User-Agent', 'RogueObserver/1.0'), ('Connection', 'close'),
              ('Accept-Encoding', 'identity'), ('Content-Length', str(job.upload))]
    sent = now()
    event['request_at'] = round(sent - event['_start'], 6)
    counters = event.get('_bulk_progress')
    cycle = int(job.at//120)
    if job.name == 'loaded' and counters is not None:
        event['bulk_read']['request'] = counters.get(cycle, 0)
    writer.write(conn.send(h11.Request(method=method, target=job.path, headers=fields)))
    if job.upload:
        event['stage'] = 'upload'
        writer.write(conn.send(h11.Data(data=bytes(job.upload))))
    writer.write(conn.send(h11.EndOfMessage()))
    await writer.drain()
    event['sent'] = job.upload
    event['stage'] = 'headers'
    while True:
        response = conn.next_event()
        if response is h11.NEED_DATA:
            conn.receive_data(await reader.read(65536))
        elif isinstance(response, h11.Response):
            headers(event, response.status_code, sent)
            if job.name == 'loaded' and counters is not None:
                event['bulk_read']['headers'] = counters.get(cycle, 0)
        elif isinstance(response, h11.Data):
            body(job, event, len(response.data))
            if job.name == 'bulk' and counters is not None:
                counters[cycle] = event['received']
        elif isinstance(response, h11.EndOfMessage):
            event['end_at'] = round(now() - event['_start'], 6)
            event['completed'] = 1
            return
        elif response is h11.PAUSED or isinstance(response, h11.ConnectionClosed):
            raise ProbeError('early_close')


def request_headers(job):
    return [(b':method', b'GET'), (b':scheme', b'https'), (b':authority', job.host.encode()),
            (b':path', job.path.encode()), (b'user-agent', b'RogueObserver/1.0'),
            (b'accept-encoding', b'identity')]


async def http2(job, event, reader, writer):
    from h2.connection import H2Connection
    from h2 import events
    conn = H2Connection()
    conn.initiate_connection()
    start = now()
    for i in range(job.count if job.spacing else 1):
        if i:
            event['stage'] = 'idle'
            await asyncio.sleep(max(0, start + job.spacing*i - now()))
        event['stage'] = 'headers'
        sent = now()
        # A spaced job can have long idle periods. Retain the boundaries of
        # each burst, never interpret idle time as parallel HTTP traffic.
        batch = dict(request_at=round(sent-event['_start'], 6))
        event.setdefault('h2_batches', []).append(batch)
        event.setdefault('request_at', batch['request_at'])
        streams = {}
        for _ in range(1 if job.spacing else job.count):
            key = conn.get_next_available_stream_id()
            streams[key] = 0
            conn.send_headers(key, request_headers(job), end_stream=True)
        writer.write(conn.data_to_send())
        await writer.drain()
        # A long-lived control must not mask a stalled request.
        async with asyncio.timeout(10):
            while streams:
                buf = await reader.read(65536)
                if not buf:
                    raise ProbeError('early_close')
                for e in conn.receive_data(buf):
                    if isinstance(e, events.ResponseReceived) and e.stream_id in streams:
                        headers(event, dict(e.headers)[b':status'], sent)
                        batch.setdefault('headers_at', round(now()-event['_start'], 6))
                    elif isinstance(e, events.DataReceived):
                        conn.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
                        if e.stream_id in streams:
                            streams[e.stream_id] += len(e.data)
                            body(job, event, len(e.data))
                    elif isinstance(e, events.StreamEnded) and e.stream_id in streams:
                        size = streams.pop(e.stream_id)
                        if job.download and size != job.download:
                            raise ProbeError('length_mismatch')
                        event['completed'] += 1
                        event.setdefault('responses_ms', []).append(elapsed(sent))
                        if not streams:
                            batch['end_at'] = round(now()-event['_start'], 6)
                    elif isinstance(e, events.StreamReset) or (isinstance(e, events.ConnectionTerminated) and streams):
                        raise ProbeError('stream_closed')
                if data := conn.data_to_send():
                    writer.write(data)
                    await writer.drain()
    event['end_at'] = batch['end_at']


async def http3(target, ip, job, event):
    """Drive QUIC on a connected, VPN-bound IPv4 socket with TLS verification enabled."""
    from aioquic.h3.connection import H3Connection, H3_ALPN
    from aioquic.h3.events import HeadersReceived, DataReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, StreamReset
    config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                               server_name=job.host, verify_mode=ssl.CERT_REQUIRED)
    conn = QuicConnection(configuration=config)
    loop = asyncio.get_running_loop()
    addr = (ip, 443)
    event['stage'] = 'quic'
    with target.bind(ip, socket.SOCK_DGRAM) as sock:
        await loop.sock_connect(sock, addr)
        start = now()
        conn.connect(addr, now=start)
        h3 = None
        while True:
            for data, _ in conn.datagrams_to_send(now=now()):
                await loop.sock_sendall(sock, data)
            timer = conn.get_timer()
            try:
                async with asyncio.timeout(None if timer is None else max(0, timer - now())):
                    buf = await loop.sock_recv(sock, 65536)
            except TimeoutError:
                conn.handle_timer(now=now())
            else:
                conn.receive_datagram(buf, addr, now=now())
            while (e := conn.next_event()) is not None:
                if isinstance(e, (ConnectionTerminated, StreamReset)):
                    raise ProbeError('quic_closed')
                if isinstance(e, HandshakeCompleted):
                    event.update(quic_ms=elapsed(start), stage='headers')
                    h3 = H3Connection(conn)
                    stream = conn.get_next_available_stream_id()
                    sent = now()
                    event['request_at'] = round(sent-event['_start'], 6)
                    h3.send_headers(stream, request_headers(job), end_stream=True)
                if h3 is None:
                    continue
                for item in h3.handle_event(e):
                    if not isinstance(item, (HeadersReceived, DataReceived)) or item.stream_id != stream:
                        continue
                    if isinstance(item, HeadersReceived):
                        status = dict(item.headers).get(b':status')
                        if status is not None and not status.startswith(b'1'):
                            headers(event, status, sent)
                    else:
                        body(job, event, len(item.data))
                    if item.stream_ended:
                        event['end_at'] = round(now()-event['_start'], 6)
                        event['completed'] = 1
                        conn.close()
                        for data, _ in conn.datagrams_to_send(now=now()):
                            await loop.sock_sendall(sock, data)
                        return


async def https(target, ip, job, event):
    loop = asyncio.get_running_loop()
    h2 = job.protocol == 'h2'
    ctx = context(h2, job.name == 'tls12')
    event['stage'] = 'tcp'
    sock = target.bind(ip, socket.SOCK_STREAM)
    try:
        start = now()
        await loop.sock_connect(sock, (ip, 443))
        event.update(tcp_ms=elapsed(start), stage='tls')
        start = now()
        reader, writer = await asyncio.open_connection(sock=sock, ssl=ctx, server_hostname=job.host)
    except BaseException:
        sock.close()
        raise
    try:
        tls = writer.get_extra_info('ssl_object')
        event.update(tls_ms=elapsed(start), tls=tls.version())
        if h2 and tls.selected_alpn_protocol() != 'h2':
            raise ProbeError('alpn')
        await (http2 if h2 else http1)(job, event, reader, writer)
    finally:
        writer.close()
        try:
            async with asyncio.timeout(.25):
                await writer.wait_closed()
        except (OSError, TimeoutError):
            writer.transport.abort()


async def probe(target, job, start, deadline, *, bulk_progress=None):
    """Use a closed vocabulary for errors. Do not retain response text, names, IPs or exceptions."""
    t0 = now()
    event = dict(_start=start, at=round(t0-start, 6), planned=job.at, name=job.name, protocol=job.protocol,
                 site=0 if job.host == SPEED else 1 + SITES.index(job.host), sent=0, received=0,
                 completed=0, count=job.count, expected=job.download*job.count, stage='dns')
    if job.name in ('bulk', 'loaded') and bulk_progress is not None:
        event['_bulk_progress'] = bulk_progress
        if job.name == 'loaded':
            event['bulk_read'] = dict(start=bulk_progress.get(int(job.at//120), 0))
    try:
        async with asyncio.timeout(min(job.timeout, deadline-t0)):
            async with asyncio.timeout(4):
                ip = await resolve(target, job.host, job.protocol == 'dns_tcp')
            event['dns_ms'] = elapsed(t0)
            if job.protocol.startswith('dns'):
                event['completed'] = 1
            else:
                if job.protocol == 'h3':
                    await http3(target, ip, job, event)
                else:
                    await https(target, ip, job, event)
                if not event.get('status') or (job.download and job.download*job.count != event['received']):
                    raise ProbeError('length_mismatch')
            event['stage'] = 'done'
    except RouteError as exc:
        event['error'] = str(exc)
    except ProbeError as exc:
        event['error'] = str(exc)
    except TimeoutError:
        event['error'] = 'timeout'
    except ssl.SSLCertVerificationError:
        event['error'] = 'certificate'
    except ConnectionResetError:
        event['error'] = 'reset'
    except (OSError, EOFError) as exc:
        event['error'] = type(exc).__name__
    except Exception as exc:
        event['error'] = type(exc).__name__
        event['unexpected'] = True
    event['ms'] = elapsed(t0)
    event.pop('_start')
    event.pop('_bulk_progress', None)
    return event
