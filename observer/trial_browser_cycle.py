"""One explicitly authorized direct browser session, independent of the chat.

Only Observer's local controller may request a disconnect. The auxiliary
unprivileged process can only restore the same previously active service.
"""
import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes
import os
from pathlib import Path
from queue import Queue, Empty
import secrets
import subprocess
import sys
import threading
import time

import trial_betty as betty
import trial_browser as browser
import trial_workload as work
from trial_capture import Capture, valid_peers
from trial_network import discover, RouteError

# The service expires a pre-opened command pipe after 45 seconds. Keep both
# browser visits within one shared budget, leaving time for a normal start.
DIRECT_SECONDS = 22
GUARD_SECONDS = 30


def read_byte(fd, timeout):
    """Bound even a blocked pipe read. No buffered stdin lock at child exit."""
    mailbox = Queue()

    def read():
        try:
            mailbox.put(os.read(fd, 1))
        except OSError:
            mailbox.put(b'')

    threading.Thread(target=read, daemon=True).start()
    try:
        return mailbox.get(timeout=timeout)
    except Empty:
        return None


def restore_only(pid, direct, source, reply):
    """EOF after arming means the local controller died. Never disconnect."""
    mode = read_byte(source, 10)
    if mode not in (b'A', b'P'):
        return 2
    if betty.command(pid, 'status') != betty.Status('on', True, direct, False):
        return 2
    os.write(reply, b'Y')
    if mode == b'P':  # preflight. There is no path to a start command.
        return 0
    if read_byte(source, GUARD_SECONDS) == b'D':
        return 0
    # The normal controller might already be starting Betty. Never stop it
    # or send a second start while it is running. Verify pipe owner every time.
    deadline = time.monotonic() + 22
    while time.monotonic() < deadline:
        try:
            status = betty.command(pid, 'status')
        except (OSError, RouteError):
            time.sleep(.25)
            continue
        if status.direct != direct or status.sharing:
            return 2
        if not status.running:
            betty.command(pid, 'connect')
            return 3
        if status.state == 'on':
            return 0
        time.sleep(.25)
    return 2


class Guard:
    def __init__(self, initial):
        self.pid, self.direct = initial
        self.proc = None
        self.until = 0

    def arm(self, *, probe=False):
        args = [sys.executable]
        if not getattr(sys, 'frozen', False):
            args.extend(['-B', str(Path(__file__).with_name('trial.py').resolve())])
        args.extend(['_browser_restore', str(self.pid), str(int(self.direct))])
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, bufsize=0,
                                     creationflags=subprocess.CREATE_NO_WINDOW)
        self.until = time.monotonic() + GUARD_SECONDS
        self.proc.stdin.write(b'P' if probe else b'A')
        if read_byte(self.proc.stdout.fileno(), 5) != b'Y' or (not probe and not self.ready()):
            raise RouteError('guard_not_ready')

    def ready(self):
        return self.proc.poll() is None and time.monotonic() < self.until-1

    def finish(self, safe):
        if not self.proc:
            return 'not_started'
        try:
            if safe:
                self.proc.stdin.write(b'D')
        except OSError:
            pass
        finally:
            self.proc.stdin.close()
            self.proc.stdout.close()
        try:
            code = self.proc.wait(timeout=26)
        except subprocess.TimeoutExpired:
            return 'unknown'
        return {0: 'closed', 3: 'requested_restore'}.get(code, 'failed')


class BrowserPause:
    def __init__(self, initial, targets, browsers, capture):
        self.guard = Guard(initial)
        self.targets, self.browsers, self.capture = targets, browsers, capture
        self.seen = {d.resource: {} for d in targets}
        self.reason = 'stop_unconfirmed'
        self.abort = threading.Event()

    def arm(self):
        self.guard.arm()

    def check(self, target):
        if self.abort.is_set():
            raise RouteError(self.reason)
        if not self.capture.ready():
            issue = 'sensor_lost'
        elif time.monotonic() >= self.deadline or not self.guard.ready():
            issue = 'deadline'
        else:
            try:
                if browser.physical(target.peer) == target.local:
                    return
            except (OSError, ValueError, RouteError):
                pass
            issue = 'direct_route'
        self.reason = issue
        self.abort.set()
        raise RouteError(issue)

    def collect(self, begin):
        self.reason = 'browser_failed'
        self.deadline = min(begin + DIRECT_SECONDS, self.guard.until-2)
        if len(self.targets) == 1:  # Keep the original sequential RFC control.
            target, = self.targets
            for name, path in self.browsers.items():
                self.check(target)
                self.seen[target.resource][name] = browser.visit(
                    path, target, deadline=min(time.monotonic()+9, self.deadline), check=lambda: self.check(target))
                self.check(target)
        else:
            with ThreadPoolExecutor(max_workers=2) as pool:
                for i, target in enumerate(self.targets):
                    self.check(target)
                    now = time.monotonic()
                    until = now + (self.deadline-now-.5)/(len(self.targets)-i)
                    if until-now < .5:
                        break
                    jobs = {name: pool.submit(browser.visit, path, target, deadline=until,
                                              check=lambda d=target: self.check(d))
                            for name, path in self.browsers.items()}
                    failure = None
                    for name, job in jobs.items():
                        try:
                            self.seen[target.resource][name] = job.result()
                        except OSError:
                            self.seen[target.resource][name] = browser.Visit(set(), 'browser_failed')
                        except RouteError as exc:
                            failure = exc
                    if failure:
                        raise failure
                    self.check(target)
        self.reason = None


def preflight(selected):
    if ctypes.windll.shell32.IsUserAnAdmin():
        raise ValueError('Запустите Observer без повышения прав. UAC нужен только сенсору.')
    browsers = {b: browser.executable(b) for b in browser.PATHS if selected in ('both', b)}
    if not browsers:
        raise ValueError('Не выбран контрольный браузер.')
    target = discover('betty')
    initial = betty.preflight(target)
    return target, initial, browsers


def check(selected, *, combined=False):
    _, initial, browsers = preflight(selected)
    guard = Guard(initial)
    try:
        guard.arm(probe=True)
    finally:
        result = guard.finish(False)
    if result != 'closed':
        raise RouteError('guard_not_ready')
    result = dict(betty=True, browsers=list(browsers), guard_checked=True, direct=False, capture_started=False)
    if combined:
        result['betty_diagnostics'] = isinstance(betty.dial_snapshot(initial[0]), dict)
        result['resources'] = list(browser.RESOURCES)
    return result


async def destination(target, host=browser.HOST):
    # Resolve only the fixed site through Betty. The elevated sensor can then
    # be ready before the direct route exists. No DNS lookup in the pause.
    return await asyncio.wait_for(work.resolve(target, host), timeout=5)


async def destinations(target, resources):
    return await asyncio.gather(*(destination(target, browser.RESOURCES[r][0]) for r in resources))


def observe_return(target, capture):
    """Continue passive observation for 5 seconds after route verification."""
    start = time.monotonic()
    while capture.ready():
        remaining = start + betty.OBSERVE_SECONDS - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(.1, remaining))
    target.verify()
    return round(time.monotonic()-start, 3)


def opening_trial(row, record, capture, pid, seconds):
    """Only gateway packets reach the usual connect/replay pipeline."""
    from trial_report import summarize
    from trial_calibration import tunnel_samples
    reason = capture.reason
    if not record.get('opening_armed'):
        reason = reason or 'handoff_failed'
    elif not capture.windows or capture.windows[0].get('boundary') != 'opening':
        reason = reason or 'missing_opening'
    ok = row['route_verified'] and not reason and not row.get('return_error')
    started = record.get('connect_utc', row['utc']) + record.get('verified_ms', 0)/1000
    run = dict(id=row['id'], utc=started, version=work.VERSION, profile='connect',
               label='Betty + HTTPS', vpn='betty', planned=0, events=[], samples=[], seconds=seconds,
               duration=betty.OBSERVE_SECONDS, state='complete' if ok else 'partial', capture=reason,
               stop_reason=None if ok else row.get('return_error') or reason or row['reason'] or 'betty_route',
               windows=capture.windows, reconnect=record)
    if row['restored'] and 'connect_utc' in record:
        record['diagnostics'] = betty.diagnostics(pid, capture.links, summarize(run)['opening'])
    result = summarize(run)
    o = result['opening']
    trace = []
    accepted, why = tunnel_samples(run, Counter(), trace)
    row['opening'] = dict(coverage=o['coverage'], first_syn_ms=o['first_syn_ms'],
                          observed=o['observed'], initial=o['initial'], diagnostics=o['diagnostics']['state'],
                          capture=reason, accepted=len(accepted), reason=why, tcp=trace)
    return run, result


def finalize(store, row, pause, capture, record, pid, seconds):
    trial = None
    samples = {}
    prefixes = []
    if row['combined'] and row['disconnect_attempted']:
        trial = opening_trial(row, record, capture, pid, seconds)
    if row['disconnect_attempted']:
        exclude = None
        if not row['route_verified'] or capture.reason or row['guard'] != 'closed':
            exclude = 'capture'
        elif record.get('control_aborted'):
            exclude = 'control_aborted'
        sites = []
        for i, d in enumerate(pause.targets):
            seen = pause.seen[d.resource]
            for name in pause.browsers:
                seen.setdefault(name, browser.Visit(set(), 'no_visit'))
            sites.append((d.resource, seen, capture.direct[i] if row['combined'] else capture))
        row['sites'], row['results'], samples = browser.assess(sites, pause.browsers, exclude, prefixes=prefixes)
        if exclude and not row['reason']:
            row['reason'] = capture.reason or ('guard_failed' if row['guard'] != 'closed' else exclude)
        if not exclude and not row['reason']:
            if not all(r['accepted'] for r in row['results']):
                row['reason'] = 'insufficient_samples'
            elif trial and not row['opening']['accepted']:
                row['reason'] = 'insufficient_opening'
            elif any(v['reason'] for s in row['sites'] for v in s['visits']):
                row['reason'] = 'incomplete_visits'
            else:
                row['state'] = 'complete'
    store.save_cycle(row, samples=samples, trial=trial, prefixes=prefixes)
    if trial or any(samples.values()):
        # Samples and restoration status are already committed. A renderer
        # error must not be mistaken for an interrupted browser cycle.
        def update(name, module, **kwargs):
            try:
                module.publish(store, **kwargs)
                row[name + '_updated'] = True
            except Exception as exc:
                row[name + '_updated'] = False
                row[name + '_error'] = type(exc).__name__

        import trial_calibration
        update('calibration', trial_calibration)
        if trial:
            import trial_markdown
            update('report', trial_markdown, calibration_ready=row['calibration_updated'], worker_idle=True)
        store.save_cycle(row)
    return row


def run(store, selected, uac, progress, *, combined=False):
    target, initial, browsers = preflight(selected)
    if combined and not isinstance(betty.dial_snapshot(initial[0]), dict):
        raise ValueError('Нет диагностики каналов Betty. VPN не отключался.')
    resources = list(browser.RESOURCES) if combined else ['rfc']
    try:
        peers = asyncio.run(destinations(target, resources))
    except (OSError, work.ProbeError, RouteError, ValueError):
        raise ValueError('Не удалось получить адрес контрольного ресурса через Betty. VPN не отключался.') from None
    if target.peer in peers or (combined and not valid_peers(peers, target.peer)):
        raise ValueError('Нет разных публичных адресов ресурсов и отдельного шлюза. VPN не отключался.')
    targets = [browser.Direct(target.local, ip, resource=r) for r, ip in zip(resources, peers, strict=True)]
    capture = Capture()
    pause = BrowserPause(initial, targets, browsers, capture)
    row = dict(id=secrets.token_hex(8), utc=time.time(), state='preparing', browsers=list(browsers),
               combined=combined, resources=resources, restored=False, route_verified=False, results=[], reason=None)
    store.save_cycle(row)
    progress(f"{row['id']} • проверяю сенсор до отключения Betty")
    record = dict(browser_cycle=True) if combined else {}
    seconds = 0
    try:
        if combined:
            capture.start(target, 120, 'required', uac, reconnect=True, browser_peers=peers)
        else:
            capture.start(targets[0], 120, 'required', uac, control=True)
        if not capture.ready():
            raise RouteError('sensor_not_ready')
        target.verify()
        row['state'] = 'armed'
        store.save_cycle(row)
        progress(f"{row['id']} • автономный контроль браузеров, повторно не запускайте")
        fresh = betty.reconnect(target, initial, capture, record, browser_pause=pause)
        if record.get('control_aborted'):
            row['reason'] = pause.reason or 'control_aborted'
        if combined and record.get('opening_armed'):
            try:
                seconds = observe_return(fresh, capture)
            except (OSError, RouteError):
                row['return_error'] = 'route_changed'
                row['reason'] = 'route_changed'
    except RouteError as exc:
        row['reason'] = str(exc)
    except (OSError, ValueError):
        row['reason'] = 'local_error'
    finally:
        attempted = 'disconnect_utc' in record
        row.update(disconnect_attempted=attempted, restored=bool(record.get('restored')),
                   route_verified=record.get('verified_ms') is not None and not row.get('return_error'),
                   pause_ms=record.get('stop_ms'), ready_ms=record.get('ready_ms'),
                   verified_ms=record.get('verified_ms'))
        row['guard'] = pause.guard.finish(not attempted or row['restored'])
        capture.stop()
        row['capture'] = capture.reason
        row['state'] = ('cancelled' if not attempted else
                        'recovery_unverified' if not row['route_verified'] else 'partial')
        store.save_cycle(dict(row, state='processing') if attempted else row)
    return finalize(store, row, pause, capture, record, initial[0], seconds)
