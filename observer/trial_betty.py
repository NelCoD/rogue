"""Local, unprivileged control of the already connected Betty service.

Use the same pipe, server identity check and three commands as the Windows
client. No profiles, logs, service configuration or route changes by Observer.
"""
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
import json
import time

from trial_network import RouteError, discover

PIPE = r'\\.\pipe\BettyVPN.v1'
MAX_RESPONSE = 1 << 20
OBSERVE_SECONDS = 5


@dataclass(frozen=True)
class Status:
    state: str
    running: bool
    direct: bool
    sharing: bool


def decode(raw):
    """Keep only four fields. In particular, never forward service error text or cards."""
    try:
        row = json.loads(raw)
        if (row['state'] not in ('on', 'off', 'loading', 'error')
                or type(row['running']) is not bool or type(row['direct']) is not bool):
            raise ValueError
        wifi = row.get('wifi', {})
        return Status(row['state'], row['running'], row['direct'],
                      bool(wifi.get('enabled') or wifi.get('clients')))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise RouteError('betty_protocol') from None


def service_pid():
    import psutil
    try:
        service = psutil.win_service_get('BettyVPN')
        pid = service.pid()
        if pid and service.status() == 'running':
            return pid
    except psutil.Error:
        pass
    raise RouteError('betty_service')


@contextmanager
def pipe(pid):
    import _winapi as win
    # SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, like betty.cpp.
    flags = win.FILE_FLAG_OVERLAPPED | 0x00100000 | 0x00010000
    handle = win.CreateFile(PIPE, win.GENERIC_READ | win.GENERIC_WRITE, 0, 0,
                            win.OPEN_EXISTING, flags, 0)
    try:
        actual = ctypes.c_uint32()
        api = ctypes.WinDLL('kernel32.dll', winmode=0x800)
        if (not api.GetNamedPipeServerProcessId(ctypes.c_void_p(handle), ctypes.byref(actual))
                or not pid or actual.value != pid or service_pid() != pid):
            raise RouteError('betty_identity')
        yield handle
    finally:
        win.CloseHandle(handle)


def exchange(handle, action, timeout=2, *, diagnostics=False):
    """One bounded newline-terminated JSON exchange on Betty's byte pipe."""
    import _winapi as win
    if action not in ('status', 'connect', 'disconnect'):
        raise ValueError('unsupported command')
    deadline = time.monotonic() + timeout

    def finish(op, status):
        if status == win.ERROR_IO_PENDING:
            ms = max(0, int((deadline - time.monotonic()) * 1000))
            if win.WaitForSingleObject(op.event, ms) != win.WAIT_OBJECT_0:
                op.cancel()
                op.GetOverlappedResult(True)
                raise TimeoutError
        count, err = op.GetOverlappedResult(True)
        if err or not count:
            raise OSError('betty_pipe')
        return count

    request = {'action': action}
    if diagnostics:
        if action != 'status':
            raise ValueError('diagnostics requires status')
        request['value'] = 'observer-v1'
    data = json.dumps(request).encode('ascii')
    if finish(*win.WriteFile(handle, data, overlapped=True)) != len(data):
        raise OSError('betty_pipe')
    buf = bytearray()
    while len(buf) < MAX_RESPONSE:
        op, status = win.ReadFile(handle, 16384, overlapped=True)
        finish(op, status)
        buf.extend(op.getbuffer())
        if buf.endswith(b'\n'):
            status = decode(buf)
            if diagnostics:
                return json.loads(buf).get('observerV1') if status.running and status.state == 'on' else None
            return status
    raise RouteError('betty_protocol')


def command(pid, action):
    with pipe(pid) as channel:
        return exchange(channel, action)


REASONS = {'main': ('session', 'recovery', 'redial'), 'ssh': ('session', 'recovery', 'redial'),
           'parallel': ('primary_busy', 'redial'),
           'udp': ('udp_demand', 'redial')}


def correlate(snapshot, links, connections, connect_utc):
    """Keep anonymous numbers only. Require an unambiguous port AND time match."""
    if snapshot is None:
        return dict(state='unsupported', events=[])
    events = snapshot['events'] or []
    omitted = snapshot['omitted']
    if (type(events) is not list or len(events) > 128 or type(omitted) is not int or omitted < 0):
        raise ValueError
    result = []
    candidates = []
    for event in events:
        role, reason = event['role'], event['reason']
        if (role not in REASONS or reason not in REASONS[role]
                or not all(type(event[k]) is int for k in ('port', 'startMs', 'tcpUs', 'attempt'))
                or not 1 <= event['port'] <= 65535 or not 1 <= event['attempt'] <= 100000
                or not 0 <= event['tcpUs'] <= 300_000_000):
            raise ValueError
        start = round(event['startMs'] - connect_utc * 1000, 2)
        if not -100 <= start <= 1900_000:
            continue
        matches = [f['connection'] for f in connections
                   if links.get(f['connection']) == event['port'] and abs(f['syn_ms']-start) <= 250]
        candidates.append(matches)
        result.append(dict(role=role, reason=reason, at_ms=start, tcp_ms=round(event['tcpUs']/1000, 3),
                           attempt=event['attempt'], connection=None))
    for row, matches in zip(result, candidates):
        if len(matches) == 1 and sum(matches[0] in group for group in candidates) == 1:
            row['connection'] = matches[0]
    return dict(state='available', omitted=omitted, events=result)


def dial_snapshot(pid):
    with pipe(pid) as channel:
        return exchange(channel, 'status', diagnostics=True)


def diagnostics(pid, links, opening):
    try:
        snapshot = dial_snapshot(pid)
        return correlate(snapshot, links, opening['connections'], opening['connect_utc'])
    except (OSError, RouteError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return dict(state='unavailable', events=[])
    finally:
        links.clear()


def preflight(target):
    if target.vpn != 'betty' or not (target.peer and target.port and target.outer):
        raise RouteError('betty_only')
    pid = service_pid()
    try:
        status = command(pid, 'status')
    except OSError:
        raise RouteError('betty_pipe') from None
    if not status.running or status.state != 'on':
        raise RouteError('betty_not_ready')
    if status.sharing:
        raise RouteError('betty_sharing')
    return pid, status.direct


def same_gateway(a, b):
    return (a.outer, a.local, a.peer, a.port) == (b.outer, b.local, b.peer, b.port)


def reconnect(target, initial, capture, record, *, browser_pause=None):
    """One stop at most. Restore locally even if the disconnect reply is lost.

    No stdout, disk, chat or external requests during a normal reconnect.
    Only the explicitly authorized browser cycle can run a bounded direct
    probe here. Both verified pipe handles must be open before the first command.
    """
    pid, direct = initial
    if preflight(target) != initial:
        raise RouteError('betty_changed')
    if not same_gateway(target, discover('betty')):
        raise RouteError('betty_changed')
    with pipe(pid) as stop, pipe(pid) as start:
        if not capture.ready():
            raise RouteError('sensor_not_ready')
        if browser_pause is not None:
            browser_pause.arm()
            if not capture.ready():
                raise RouteError('sensor_not_ready')
        begin = time.monotonic()
        record.update(disconnect_utc=capture.epoch + begin, attempts=0, restored=False)
        try:
            status = exchange(stop, 'disconnect', timeout=28)
        except (OSError, RouteError):
            # The service might have finished after the pipe was closed.
            record['stop_reply_lost'] = True
            status = None
        if status and status.running:
            # A stop can time out while the service is still tearing down the
            # previous adapter. Only start after observing that it has stopped.
            until = time.monotonic() + 6
            while status.running:
                if time.monotonic() >= until:
                    raise RouteError('betty_still_running')
                time.sleep(.075)
                try:
                    status = command(pid, 'status')
                except (OSError, RouteError):
                    continue
        if browser_pause is not None:
            # A missing disconnect acknowledgement never authorizes a visit.
            if status == Status('off', False, direct, False):
                try:
                    browser_pause.collect(begin)
                except Exception:
                    # Do not let a browser failure skip the pre-opened start handle.
                    record['control_aborted'] = True
            else:
                record['control_aborted'] = True
            if record.get('browser_cycle'):
                # The direct phase may be incomplete. Always try to observe
                # restoration. Neither a failed handoff nor a lost sensor
                # may prevent the already prepared connect command.
                try:
                    record['opening_armed'] = capture.begin_opening()
                except Exception:
                    record['opening_armed'] = False
        now = time.monotonic()
        record.update(connect_utc=capture.epoch + now, stop_ms=round((now-begin)*1000, 2), attempts=1)
        try:
            status = exchange(start, 'connect')
        except (OSError, RouteError):
            record['start_reply_lost'] = True
    # Betty's own recovery deadline is 15 s. Retry a start only after seeing
    # the service stopped. Never issue another disconnect.
    deadline = now + 38
    while time.monotonic() < deadline:
        try:
            status = command(pid, 'status')
        except (OSError, RouteError):
            time.sleep(.15)
            continue
        if status.running and status.state == 'on':
            record.update(restored=True, ready_ms=round((time.monotonic()-now)*1000, 2))
            if status.direct != direct:
                raise RouteError('betty_changed')
            break
        if not status.running:
            if record['attempts'] >= 2:
                raise RouteError('betty_restore')
            record['attempts'] += 1
            try:
                command(pid, 'connect')
            except (OSError, RouteError):
                pass
        time.sleep(.075)
    else:
        raise RouteError('betty_restore')
    # Wintun is recreated by the service. Discard its old index, source and DNS.
    deadline = time.monotonic() + 5
    while True:
        try:
            fresh = discover('betty')
            ports = fresh.verify()
            break
        except (RouteError, OSError):
            if time.monotonic() >= deadline:
                raise RouteError('betty_route') from None
            time.sleep(.1)
    if not same_gateway(target, fresh):
        raise RouteError('betty_gateway_changed')
    record.update(verified_ms=round((time.monotonic()-now)*1000, 2), active_tcp=len(ports))
    if not capture.ready():
        raise RouteError('sensor_lost')
    return fresh
