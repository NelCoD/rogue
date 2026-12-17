"""Codex entry point for Windows. Run from the repository with python -B observer/trial.py."""
import argparse
import asyncio
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import threading
import time

if not getattr(sys, 'frozen', False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'state/observer-build/deps'))

from history import LABEL
from trial_capture import Capture
from trial_network import RouteError, discover
from trial_report import compare, history_entries, previous_for, render, summarize, worker_lost
from trial_store import Trials, exclusive
from trial_markdown import publish
import trial_workload as work
import trial_betty as betty

ROUTE_ERRORS = {
    'no_unique_virtual_interface': 'Нужен один активный виртуальный адаптер VPN. Проверьте подключение или --interface.',
    'no_unique_gateway': 'Нет однозначного TCP-шлюза выбранной службы или процесса.',
    'no_unique_uplink': 'Не найден единственный физический маршрут до заданного шлюза.',
    'vpn_unverified': 'Нельзя подтвердить VPN по одному виртуальному адаптеру. Уточните --vpn other и интерфейс.',
    'no_tunnel_dns': 'Для DNS нет маршрута через выбранный VPN.',
    'gateway_disconnected': 'Соединения с выбранным шлюзом завершились.',
    'tunnel_changed': 'Сменился адрес или маршрут VPN.',
    'betty_only': 'Переподключение доступно только для уже работающей Betty.',
    'betty_service': 'Не удалось проверить работающую службу BettyVPN.',
    'betty_identity': 'Ответил другой процесс. Команды не отправлены.',
    'betty_protocol': 'Не удалось проверить ответ службы Betty.',
    'betty_pipe': 'Командный канал Betty недоступен. Запустите от имени владельца Betty.',
    'betty_not_ready': 'Служба не подтверждает готовность Betty.',
    'betty_sharing': 'Активна раздача Wi-Fi через Betty. Переподключение отменено.',
    'betty_changed': 'Во время подготовки изменилась служба, настройка или маршрут Betty.',
    'betty_still_running': 'Служба не подтвердила остановку прежнего подключения Betty.',
    'betty_restore': 'Не удалось подтвердить восстановление Betty. Проверьте подключение в окне Betty.',
    'betty_route': 'Служба готова, но новый маршрут Betty не подтверждён. Нагрузка отменена.',
    'betty_gateway_changed': 'Изменился внешний шлюз или адаптер. Нагрузка отменена.',
    'sensor_not_ready': 'Захват не готов. VPN не отключался.',
    'sensor_lost': 'Во время подключения прервался захват. Нагрузка отменена.',
    'guard_not_ready': 'Не запущен резервный процесс восстановления. VPN не отключался.',
}


def emit(data):
    print(json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(',', ':')), flush=True)


def progress(msg):
    try:
        print(msg, file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass  # The local worker must finish even when its caller goes away.


def local_worker():
    """Keep control, capture, workload and persistence in one independent process.

    Neither a dropped chat session nor closing the forwarding console should
    interrupt restoration. No stdin or heartbeats from the caller are required.
    """
    command = [sys.executable]
    if not getattr(sys, 'frozen', False):
        command.extend(['-B', str(Path(__file__).resolve())])
    command.extend(['_local', *sys.argv[1:]])
    proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)

    def relay():
        with proc.stderr:
            for line in proc.stderr:
                progress(line.decode('utf-8', 'replace').rstrip())

    reader = threading.Thread(target=relay, daemon=True)
    reader.start()
    try:
        with proc.stdout:
            output = proc.stdout.read()
        code = proc.wait()
        reader.join()
        if output:
            print(output.decode('utf-8', 'replace').replace('\r\n', '\n').rstrip())
        return code
    except KeyboardInterrupt:
        where = 'browser-status' if sys.argv[1:2] == ['browser-cycle'] else 'list и replay'
        progress(f'Локальный процесс продолжает работу. Состояние доступно через {where}.')
        return 2


def dependencies():
    import importlib
    for module in ('psutil', 'h11', 'dns.message', 'h2.connection', 'aioquic.h3.connection',
                   'aioquic.quic.connection'):
        importlib.import_module(module)


def prepare_reports():
    """Load live-run report code before arming the sensor, not after a long measurement."""
    import trial_audit
    import trial_browser
    import trial_calibration
    import trial_series
    import trial_validation


def publish_saved(store, result):
    """Publication is recoverable offline. A failure must not prompt another live run."""
    try:
        path = publish(store, worker_idle=True)
    except Exception as exc:
        # This boundary is after the final commit. Never print an exception
        # carrying data from a report or the contents of a third-party file.
        result['report_error'] = type(exc).__name__
        progress(f"Запись {result['id']} сохранена. Ошибка отчёта ({result['report_error']}). "
                 "Обновите отчёт командой report без повторного замера.")
    else:
        progress(f'Отчёт  {path}')


def self_test():
    """Local only. Also exercises dynamically imported DNS record classes in the EXE."""
    from aioquic.h3.connection import H3_ALPN
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    import dns.message
    import dns.rrset
    from trial_audit import calibrated
    from trial_calibration import lab
    from trial_validation import check_lab
    dependencies()
    answer = dns.message.make_response(dns.message.make_query('test.invalid.', 'A'))
    answer.answer.append(dns.rrset.from_text('test.invalid.', 60, 'IN', 'CNAME', 'site.invalid.'))
    answer.answer.append(dns.rrset.from_text('site.invalid.', 60, 'IN', 'A', '192.0.2.1'))
    a = dns.message.from_wire(answer.to_wire()).resolve_chaining().answer
    if not a or a[0].address != '192.0.2.1':
        raise ValueError('DNS self-test')
    work.context(True, False)
    QuicConnection(configuration=QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN))
    emit(dict(offline=True, regression=calibrated(), calibration=lab()['data']['sha256'],
              validation=check_lab(lab()),
              profiles={p: len(work.plan(p)) for p in work.DURATIONS}))


# Each workload start uses a fraction between 0 and .3 of a second. Choose
# the centre of the gap, keeping route checks at most two seconds apart.
POLL_PHASE = .65


def next_poll(elapsed):
    candidate = POLL_PHASE + 2*int(elapsed//2)
    return candidate if candidate > elapsed else candidate+2


class EventLoopClock:
    """Keep only the worst local timer lag in each observed second."""
    interval = .1

    def __init__(self, run, start):
        self.start = start
        self.loop = asyncio.get_running_loop()
        self.peaks = run['loop_peaks'] = []
        self.timer = self.loop.call_later(self.interval, self.pulse, time.monotonic()+self.interval)

    def pulse(self, due):
        actual = time.monotonic()
        elapsed = actual-self.start
        lag = round(max(0, actual-due)*1000, 3)
        if not self.peaks or self.peaks[-1][0] != int(elapsed):
            self.peaks.append([int(elapsed), lag])
        elif self.peaks[-1][1] < lag:
            self.peaks[-1][1] = lag
        self.timer = self.loop.call_later(self.interval, self.pulse, actual+self.interval)

    def close(self):
        self.timer.cancel()


async def measure(run, target, capture, store):
    start = time.monotonic()
    run['utc'] = (capture.epoch + start if 'reconnect' in run else time.time())
    deadline = start + run['duration']
    jobs = [] if run['profile'] == 'connect' else work.plan(run['profile'])
    # Local counters only. A complete run holds at most 15 integers.
    bulk_progress = {}
    index = 0
    active = set()
    previous = None
    tick = 0
    checkpoint = 30 + POLL_PHASE
    early = 'reconnect' in run
    run['state'] = 'running'
    run['scheduler_version'] = 2
    monitor = EventLoopClock(run, start) if jobs else None

    def save():
        run['seconds'] = round(time.monotonic()-start, 3)
        run['windows'] = capture.windows.copy()
        run['capture'] = capture.reason
        store.put(run, summarize(run))

    def read_interfaces():
        # A slow Windows socket enumeration must not suspend in-flight HTTP.
        # Never pass sockets, tasks or the SQLite connection to this thread.
        before = time.monotonic()
        ports = target.verify()
        counters = target.counters()
        end = time.monotonic()
        return ports, dict(at=round(end-start, 6), poll_ms=round((end-before)*1000,3), **counters)

    async def sample():
        nonlocal previous
        # No additional jobs are dispatched until this check succeeds.
        ports, sample = await asyncio.to_thread(read_interfaces)
        if ports is not None:
            sample.update(sockets=len(ports), changed=int(previous is not None and ports != previous))
        previous = ports
        run['samples'].append(sample)

    def collect(done):
        for task in done:
            active.remove(task)
            run['events'].append(task.result())

    try:
        save()
        while True:
            t = time.monotonic()
            elapsed = t - start
            collect([task for task in active if task.done()])
            if t >= deadline:
                await sample()
                run['state'] = 'complete' if index == len(jobs) and not active else 'partial'
                if run['state'] != 'complete':
                    run['stop_reason'] = 'deadline'
                break
            if elapsed >= tick:
                await sample()
                tick = next_poll(elapsed)
                continue
            if early and capture.windows:
                save()
                early = False
                continue
            if elapsed >= checkpoint:
                save()
                progress(f"{int(elapsed)} с • выполнено {len(run['events'])}/{len(jobs)} • "
                         f"окон Packet Monitor {len(capture.windows)}")
                checkpoint += 30
                continue
            if index < len(jobs) and jobs[index].at <= elapsed:
                if elapsed - jobs[index].at > 2:
                    raise RouteError('schedule_interrupted')
                job = jobs[index]
                index += 1
                active.add(asyncio.create_task(work.probe(target, job, start, deadline-0.25,
                                                          bulk_progress=bulk_progress)))
                continue
            next_at = jobs[index].at if index < len(jobs) else run['duration']
            await asyncio.sleep(max(0, min(.25, next_at-elapsed, tick-elapsed, checkpoint-elapsed, deadline-t)))
    except RouteError as exc:
        run.update(state='partial', stop_reason=str(exc))
    except asyncio.CancelledError:
        run.update(state='cancelled', stop_reason='interrupted')
    except Exception as exc:
        run.update(state='failed', stop_reason=type(exc).__name__)
        raise
    finally:
        if monitor is not None:
            monitor.close()
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)
        run['seconds'] = round(time.monotonic()-start, 3)


def execute(args, target):
    prepare_reports()
    standalone = args.profile == 'connect'
    duration = betty.OBSERVE_SECONDS if standalone else work.DURATIONS[args.profile]
    if args.label and not LABEL.fullmatch(args.label):
        raise ValueError('Метка до 32 знаков без адресов и служебных символов.')
    run = dict(id=secrets.token_hex(8), version=work.profile_version(args.profile), profile=args.profile, duration=duration,
               label=args.label or target.vpn, vpn=target.vpn, planned=0 if standalone else len(work.plan(args.profile)),
               stop_reason=None, events=[], samples=[], windows=[], seconds=0)
    capture = Capture()
    with exclusive(), closing(Trials()) as store:
        try:
            initial = betty.preflight(target) if args.reconnect else None
            progress(f"Observer {run['id']} • проверяю внешний сенсор")
            capture.start(target, duration, args.capture, not args.no_uac,
                          reconnect=args.reconnect, reveal=args.show_sni)
            if capture.reason and args.capture == 'required':
                raise ValueError('Нет захвата Packet Monitor — ' + capture.reason)
            target.verify()
            if args.reconnect:
                if not capture.ready():
                    raise RouteError('sensor_not_ready')
                run.update(utc=time.time(), state='reconnecting', capture=None, reconnect={})
                store.put(run, summarize(run))
                progress(f"{run['id']} • захват активен, локально переподключаю Betty")
                target = betty.reconnect(target, initial, capture, run['reconnect'])
                progress(f"{run['id']} • Betty подключена, новый маршрут проверен")
            progress(f"{run['id']} • {target.vpn} • {duration} с • {capture.reason or 'Packet Monitor'}")
            asyncio.run(measure(run, target, capture, store))
        except (RouteError, OSError) as exc:
            if 'utc' not in run:
                raise
            reason = str(exc) if isinstance(exc, RouteError) else 'betty_pipe'
            run.update(state='partial', stop_reason=reason)
            progress(ROUTE_ERRORS.get(reason, reason))
        finally:
            capture.stop()
            if 'utc' in run:
                run['windows'] = capture.windows
                run['capture'] = capture.reason
                result = summarize(run)
                if (args.reconnect and run['reconnect'].get('restored')
                        and isinstance(capture.links, dict)):
                    run['reconnect']['diagnostics'] = betty.diagnostics(initial[0], capture.links, result['opening'])
                    result = summarize(run)
                store.put(run, result)
        if run['state'] in ('complete','partial','cancelled'):
            publish_saved(store, result)
    # Live display is deliberately after all storage and report operations.
    if args.show_sni:
        groups = {r['sni_group'] for r in result['opening']['connections']}
        result['live_sni'] = {k: v for k, v in capture.names.items() if k in groups}
    if args.json:
        emit(result)
    else:
        print(render(result))
        for key, name in result.get('live_sni', {}).items():
            print(f'SNI №{key}  {name}')
    if run['state'] != 'complete':
        return 2
    if args.capture == 'required' and result['dpi']['quality'] != 'local':
        return 3
    if args.reconnect and result['opening']['coverage'] != 'observed':
        return 3
    return 0


def current_snapshot(store, sample):
    """Recheck a pending checkpoint under the worker's OS lock. No recovery actions."""
    pending = ('running','reconnecting')
    if sample['state'] not in pending or sys.platform != 'win32':
        return sample
    try:
        with exclusive():
            # The worker may have finished between the first read and lock acquisition.
            newest = store.get(sample['id'])[0]
            if newest['state'] not in pending:
                return newest
            return worker_lost(newest)
    except ValueError:
        # A live worker owns the lock. Never retry a connection based on elapsed time.
        return sample


def list_row(store, saved):
    if saved['state'] in ('running','reconnecting'):
        saved = summarize(current_snapshot(store,store.get(saved['id'])[0]))
    return dict({k:saved.get(k) for k in ('id','utc','label','profile','state','stop_reason',
                                           'seconds','ok','attempted')}, reconnect='opening' in saved)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '_browser_restore' and sys.argv[3] in ('0', '1'):
        from trial_browser_cycle import restore_only
        return restore_only(int(sys.argv[2]), sys.argv[3] == '1', sys.stdin.fileno(), sys.stdout.fileno())
    if len(sys.argv) == 4 and sys.argv[1] == '_sensor' and getattr(sys, 'frozen', False):
        from trial_capture import worker
        return worker(*sys.argv[2:])
    local = sys.argv[1:2] == ['_local']
    if local:
        del sys.argv[1]
    parser = argparse.ArgumentParser(description='Observer • испытания подключённого VPN', allow_abbrev=False,
        epilog='connect, run --reconnect и browser-cycle с явным разрешением отключают и снова включают Betty. '
               'Другие программы могут выйти в сеть напрямую. check --reconnect только проверяет готовность.')
    parser.add_argument('action', choices=('plan', 'check', 'run', 'connect', 'list', 'show', 'replay', 'compare',
                                           'audit', 'self-test', 'report', 'browser-control', 'controls', 'calibrate', 'validate',
                                           'browser-check', 'browser-cycle', 'browser-status', 'repeatability'))
    parser.add_argument('--browser', choices=('chrome', 'edge', 'both'), default='both')
    parser.add_argument('--allow-direct', action='store_true', help='Разрешить прямой HTTPS в браузерном контроле.')
    parser.add_argument('--pause-betty', action='store_true', help='Только для browser-cycle. Кратко отключить Betty.')
    parser.add_argument('--with-opening', action='store_true',
                        help='Три браузерных ресурса и захват подключения Betty в одном browser-cycle.')
    parser.add_argument('--profile', choices=work.DURATIONS, default='short')
    parser.add_argument('--vpn', choices=('auto', 'betty', 'other'), default='auto')
    parser.add_argument('--interface', help='Адаптер VPN для --vpn other')
    parser.add_argument('--peer', help='IPv4 шлюза другого VPN, включая UDP')
    parser.add_argument('--process', help='Имя процесса другого TCP VPN')
    parser.add_argument('--capture', choices=('auto', 'required', 'counters'), default='auto')
    parser.add_argument('--no-uac', action='store_true')
    parser.add_argument('--reconnect', action='store_true',
                        help='Один раз переподключить активную Betty под захватом до нагрузки. Для check только проверка.')
    parser.add_argument('--show-sni', action='store_true',
                        help='Показать имена SNI в выводе текущего переподключения без сохранения в истории.')
    parser.add_argument('--label')
    parser.add_argument('--id')
    parser.add_argument('--against', help='ID предыдущего замера для compare')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--brief', action='store_true', help='Краткий JSON для validate или replay.')
    parser.add_argument('--details', action='store_true', help='События нагрузки и счётчики')
    args = parser.parse_args()
    if args.id is not None and (not args.id.strip() or args.action not in ('show','replay','compare','browser-status')):
        parser.error('Для сохранённой записи укажите --id ID с show, replay, compare или browser-status.')
    if args.against is not None and (not args.against.strip() or args.action != 'compare'):
        parser.error('Для сравнения с другим запуском укажите compare --against ID.')
    if args.brief and (args.action not in ('validate','replay') or args.details):
        parser.error('--brief применяется только с validate или replay, без --details.')
    if args.with_opening and args.action not in ('browser-cycle', 'browser-check'):
        parser.error('--with-opening применяется только с browser-cycle или browser-check.')
    if args.allow_direct and args.action not in ('browser-control', 'browser-cycle'):
        parser.error('--allow-direct применяется только с browser-control или browser-cycle.')
    if args.pause_betty and args.action != 'browser-cycle':
        parser.error('--pause-betty применяется только с browser-cycle.')
    if args.action == 'browser-cycle' and not (args.allow_direct and args.pause_betty):
        parser.error('Для прямого контроля с паузой нужны оба флага --pause-betty и --allow-direct.')
    if args.action in ('browser-cycle', 'browser-check', 'browser-status'):
        if (args.reconnect or args.show_sni or args.vpn != 'auto' or args.peer or args.interface
                or args.process or args.capture != 'auto' or args.label):
            parser.error('Отдельный браузерный цикл не совмещается с замером VPN. Для проверки ID есть browser-status.')
        if args.action == 'browser-status':
            with closing(Trials()) as store:
                row = store.cycle(args.id)
                if row['state'] in ('preparing', 'armed', 'processing'):
                    # Check the interprocess lock instead of trusting an old
                    # checkpoint after the controller has abruptly exited.
                    try:
                        with exclusive():
                            row = store.cycle(row['id'])
                            if row['state'] in ('preparing', 'armed', 'processing'):
                                row.update(state='interrupted', reason='worker_lost')
                    except ValueError:
                        pass  # still in use
                emit(row)
            return 0
        if sys.platform != 'win32':
            raise ValueError('Живой сбор поддерживается на Windows 11 x64.')
        import trial_browser_cycle as cycle
        if args.action == 'browser-check':
            result = cycle.check(args.browser, combined=args.with_opening)
            emit(result)
            if result.get('betty_diagnostics') is False:
                return 2
            return 0
        if not local:
            return local_worker()
        prepare_reports()
        with exclusive(), closing(Trials()) as store:
            row = cycle.run(store, args.browser, not args.no_uac, progress, combined=args.with_opening)
            emit(row)
            if row['state'] == 'recovery_unverified':
                progress('Восстановление маршрута Betty не подтверждено. Проверьте подключение в окне Betty.')
            return {'complete': 0, 'partial': 3}.get(row['state'], 2)
    if args.action == 'browser-control' and (not args.allow_direct or args.reconnect or args.show_sni
            or args.vpn != 'auto' or args.peer or args.interface or args.process or args.capture == 'counters'):
        parser.error('Для отдельного контроля нужен browser-control --allow-direct без параметров VPN.')
    if args.action == 'connect':
        args.reconnect = True
        args.profile = 'connect'
    if args.reconnect:
        if (args.action not in ('connect', 'run', 'check') or args.vpn == 'other'
                or args.peer or args.process or args.interface):
            parser.error('Переподключение предназначено для Betty в командах connect, run или check.')
        if args.capture == 'counters':
            parser.error('Для переподключения необходим Packet Monitor. Замер без пакетов отменён.')
        args.vpn, args.capture = 'betty', 'required'
    if args.show_sni and (not args.reconnect or args.action == 'check'):
        parser.error('Для вывода SNI используйте connect или run --reconnect.')
    if args.action == 'self-test':
        return self_test()
    if args.action == 'repeatability':
        from trial_series import repeatability
        with closing(Trials()) as store:
            entries = history_entries(store, lambda sample: current_snapshot(store,sample))
            emit(repeatability(store,entries=entries))
        return 0
    if args.action in ('calibrate', 'validate'):
        import trial_calibration
        import trial_validation
        with exclusive(), closing(Trials()) as store:
            if args.action == 'validate':
                data = trial_validation.publish(store)
                path = store.validation_path
            else:
                data = trial_calibration.publish(store)
                path = store.calibration_path
            if args.brief:
                emit(trial_validation.brief(data))
            elif args.json:
                emit(data)
            else:
                print(path.read_text(encoding='utf-8'))
                print(path)
        return 0
    if args.action in ('browser-control', 'controls'):
        import trial_browser
        with exclusive(), closing(Trials()) as store:
            if args.action == 'controls':
                emit(trial_browser.audit(store))
                return 0
            if sys.platform != 'win32':
                raise ValueError('Живой сбор поддерживается на Windows 11 x64.')
            results = trial_browser.collect(store, args.browser, not args.no_uac)
            emit(results)
            return 0 if all(row['accepted'] for row in results) else 3
    if args.action == 'audit':
        from trial_audit import audit
        emit(audit())
        return 0
    if args.action == 'plan':
        jobs = work.plan(args.profile)
        emit(dict(version=work.profile_version(args.profile), seconds=work.DURATIONS[args.profile],
                  jobs=[vars(j) for j in jobs],
                  synthetic_bytes=sum((j.download + j.upload)*j.count for j in jobs)))
        return 0
    if args.action in ('show', 'replay', 'list', 'compare', 'report'):
        with closing(Trials()) as store:
            if args.action == 'report':
                with exclusive():
                    print(publish(store,worker_idle=True))
                return 0
            if args.action == 'list':
                emit([list_row(store, r) for r in store.list()])
                return 0
            run, result = store.get(args.id)
            if args.action in ('replay','compare'):
                run = current_snapshot(store,run)
            if args.action == 'compare':
                result = summarize(run)
                previous = args.against or (previous_for(result, store.list()) or {}).get('id')
                if not previous:
                    raise ValueError('Нет предыдущего завершённого замера с тем же профилем, версией плана и режимом старта.')
                emit(compare(result, summarize(store.get(previous)[0])))
                return 0
            if args.action == 'replay':
                result = summarize(run)
                if args.brief:
                    from trial_report import brief
                    emit(brief(result))
                    return 0
            if args.details:
                result.update(events=run['events'], samples=run['samples'])
                if 'loop_peaks' in run:
                    result['loop_peaks'] = run['loop_peaks']
            emit(result) if args.json or args.details else print(render(result))
        return 0
    if sys.platform != 'win32':
        raise ValueError('Живой сбор поддерживается на Windows 11 x64.')
    if args.reconnect and args.action != 'check' and not local:
        return local_worker()
    dependencies()
    import psutil
    try:
        target = discover(args.vpn, args.interface, args.peer, args.process)
        if args.action == 'check':
            import ctypes
            diagnostic_support = None
            if args.reconnect:
                pid, _ = betty.preflight(target)
                diagnostic_support = isinstance(betty.dial_snapshot(pid), dict)
            emit(dict(vpn=target.vpn, virtual=True, physical=bool(target.outer),
                      gateway=bool(target.peer), sockets=len(target.verify() or []),
                      reconnect_preflight=args.reconnect, betty_diagnostics=diagnostic_support,
                      elevated=bool(ctypes.windll.shell32.IsUserAnAdmin()), counters=list(target.counters())))
            return 0
        return execute(args, target)
    except psutil.Error as exc:
        raise ValueError(f'Нет доступа к состоянию сети или службы Windows ({type(exc).__name__}).') from None


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        if stream:
            stream.reconfigure(encoding='utf-8')
    try:
        sys.exit(main())
    except (ValueError, RouteError, OSError, ImportError, sqlite3.Error) as exc:
        progress('Observer • ' + ROUTE_ERRORS.get(str(exc), str(exc)))
        sys.exit(2)
