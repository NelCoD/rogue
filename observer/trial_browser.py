"""Opt-in direct HTTPS controls. No VPN control, personal profiles or browser history."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import ctypes
import ipaddress
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time

import pktmon
import sensor
from trial_selection import candidates, decision
from trial_capture import Capture
from trial_network import index_of, route, connections, RouteError
from trial_shapes import controls

RESOURCES = {'rfc': ('www.rfc-editor.org', '/rfc/rfc9113.txt'),
             'page': ('www.debian.org', '/'),
             'small': ('www.python.org', '/robots.txt')}
HOST = RESOURCES['rfc'][0]
PATHS = {'chrome': 'Google/Chrome/Application/chrome.exe', 'edge': 'Microsoft/Edge/Application/msedge.exe'}


@dataclass(frozen=True, repr=False)
class Direct:
    local: str
    peer: str
    port: int = 443
    resource: str = 'rfc'


@dataclass(frozen=True, repr=False)
class Visit:
    ports: set
    reason: str | None = None


def physical(peer=None):
    rows = sensor.adapters()
    if any(name.casefold() == 'betty' for name, _ in rows):
        raise ValueError('Активна Betty. Прямой контроль отменён без изменения VPN.')
    routes = {route(ip) for ip in ('1.1.1.1', '8.8.8.8', '9.9.9.9', peer) if ip}
    sources = [ip for name, ip in rows if pktmon.adapter_kind(name) == 'physical'
               and routes == {index_of(name)}]
    if len(sources) != 1:
        raise ValueError('Нет единственного физического маршрута. Прямой контроль отменён.')
    return sources[0]


def executable(browser):
    for root in ('ProgramFiles', 'ProgramFiles(x86)'):
        if os.environ.get(root):
            path = Path(os.environ[root])/PATHS[browser]
            if path.is_file():
                return path
    raise ValueError('Браузер не найден — ' + browser)


def visit(browser, target, *, deadline=None, check=None):
    """Only process-tree sockets observed as established are eligible."""
    import psutil
    ports = set()
    reason = None
    host, path = RESOURCES[target.resource]
    with tempfile.TemporaryDirectory(prefix='observer-https-') as folder:
        args = [str(browser), '--headless', '--no-first-run', '--no-default-browser-check',
                '--disable-background-networking', '--disable-sync', '--user-data-dir='+folder,
                f'--host-resolver-rules=MAP {host} {target.peer}, MAP * ~NOTFOUND',
                '--dump-dom', 'https://'+host+path]
        if check:
            check()
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
            limit = time.monotonic() + 15
            if deadline is not None:
                limit = min(limit, deadline)
            next_check = 0
            children = []
            try:
                root = psutil.Process(proc.pid)
                while proc.poll() is None and time.monotonic() < limit:
                    if check and time.monotonic() >= next_check:
                        check()
                        next_check = time.monotonic() + .4
                    children = root.children(recursive=True)
                    pids = {p.pid for p in children} | {proc.pid}
                    ports.update(port for src, dst, service, port in connections(pids)
                                 if (src, dst, service) == (target.local, target.peer, target.port))
                    time.sleep(.04)
            except psutil.NoSuchProcess:
                pass
            except psutil.Error:
                reason = 'no_owner'
            finally:
                if proc.poll() is None:
                    reason = reason or 'timeout'
                    proc.terminate()
                    for child in children:
                        try:
                            child.terminate()
                        except psutil.Error:
                            pass
                proc.wait(timeout=4)
            return Visit(ports, reason or ('browser_failed' if proc.returncode else None))


def inspect_site(resource, seen, capture, *, exclude=None, prefixes=None):
    """Classify every observed flow and every unmatched owned socket once."""
    visits = {name: v if isinstance(v, Visit) else Visit(v) for name, v in seen.items()}
    owners = defaultdict(set)
    for name, v in visits.items():
        for port in v.ports:
            owners[port].add(name)
    links = capture.links
    uses = Counter(links.values())
    accounted = set()
    accepted = {name: [] for name in visits}
    rows = []
    for c in candidates(capture.windows):
        port = links.get(c.number)
        names = owners.get(port, set())
        name = next(iter(names)) if len(names) == 1 else None
        if port is not None:
            accounted.add(port)
        row = decision(c, exclude, 'no_link' if port is None else None,
                       'reused' if uses[port] > 1 else None,
                       'ambiguous' if len(names) > 1 else 'no_owner' if not names else None,
                       visits[name].reason if name else None, browser=name)
        if row['accepted']:
            accepted[name].append(c.shape)
        if prefixes is not None and row['widths']:
            prefixes.append(dict(resource=resource, browser=name, connection=c.number,
                                 shapes={str(n): c.windows[n][0] for n in row['widths']}))
        rows.append(row)
    for port in sorted(owners.keys()-accounted):
        names = owners[port]
        name = next(iter(names)) if len(names) == 1 else None
        rows.append(decision(None, exclude, 'missing_tcp', 'ambiguous' if not name else visits[name].reason,
                             browser=name))
    visits_summary = [dict(browser=name, owned=len(v.ports), accepted=len(accepted[name]),
                           reason=v.reason or ('no_owner' if not v.ports else None))
                      for name, v in visits.items()]
    return dict(resource=resource, visits=visits_summary, tcp=rows), accepted


def eligible(windows, links, owners):
    from trial_capture import ControlCapture
    return inspect_site('rfc', {'control': owners}, ControlCapture(windows, links))[1]['control']


def assess(sites, names, exclude=None, *, prefixes=None):
    """Group all sites by browser. Keep the per-site audit without raw socket identifiers."""
    reports, samples = [], {name: [] for name in names}
    owned = Counter()
    for resource, seen, capture in sites:
        report, profiles = inspect_site(resource, seen, capture, exclude=exclude, prefixes=prefixes)
        reports.append(report)
        for v in report['visits']:
            owned[v['browser']] += v['owned']
        for name, rows in profiles.items():
            samples[name].extend(rows)
    results = [dict(browser=name, owned=owned[name], accepted=len(rows), checks=controls(rows))
               for name, rows in samples.items()]
    return reports, results, samples


def collect(store, selected, uac):
    if ctypes.windll.shell32.IsUserAnAdmin():
        raise ValueError('Браузерный контроль запускается без прав администратора. UAC нужен только сенсору.')
    local = physical()  # refuse before even resolving the test site
    browsers = {b: executable(b) for b in PATHS if selected in ('both', b)}
    peer = socket.gethostbyname(HOST)
    if not ipaddress.IPv4Address(peer).is_global or physical(peer) != local:
        raise ValueError('Не подтверждён прямой маршрут к контрольному ресурсу.')
    target = Direct(local, peer)
    capture = Capture()
    seen = {}
    session = secrets.token_hex(16)
    try:
        capture.start(target, 120, 'required', uac, control=True)
        if not capture.ready():
            raise ValueError('Нет захвата Packet Monitor — ' + str(capture.reason))
        for name, path in browsers.items():
            if not capture.ready() or physical(peer) != local:
                raise ValueError('Изменился маршрут или прерван захват.')
            seen[name] = visit(path, target)
            if physical(peer) != local:
                raise ValueError('Изменился маршрут. Образцы исключены.')
    except (OSError, ValueError, RouteError):
        capture.stop()
        if capture.windows or seen:
            save(store, seen, capture, session, exclude='control_aborted')
        raise
    finally:
        if not capture.stopping:
            capture.stop()
    if capture.reason:
        save(store, seen, capture, session, exclude='capture')
        raise ValueError('Нет полного захвата — ' + capture.reason)
    return save(store, seen, capture, session)


def save(store, seen, capture, session, *, exclude=None):
    prefixes = []
    reports, results, samples = assess([('rfc', seen, capture)], seen, exclude, prefixes=prefixes)
    row = dict(id=session, utc=time.time(), browsers=list(seen), direct_only=True, sites=reports,
               state='complete' if not exclude and results and all(r['accepted'] for r in results) else 'partial',
               reason=exclude, results=results)
    store.save_cycle(row, samples=samples, prefixes=prefixes)
    return [dict(r, id=session) for r in results]


def audit(store):
    by_browser = defaultdict(list)
    runs = defaultdict(int)
    for _, name, profiles in store.controls():
        by_browser[name].extend(profiles)
        runs[name] += 1
    return {k: dict(sessions=runs[k], n=len(rows), checks=controls(rows)) for k, rows in by_browser.items()}
