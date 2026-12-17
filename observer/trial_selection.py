"""One auditable decision per TCP. No addresses, ports or TLS names in decisions."""
from collections import defaultdict
from dataclasses import dataclass

from sensor import SENSOR_VERSION
from traffic_detection.calibration import WIDTHS, qualified
from traffic_detection.classify import WINDOW

REASONS = dict(
    incompatible='версия сенсора или точка захвата', failed='сбой сенсора', missed='пропуск пакетов',
    invalid='некорректные данные', untracked='превышен лимит наблюдений', offloaded='разгрузка сетевого стека',
    incomplete='неполный захват', continued='начало до окна', no_syn='нет исходящего SYN',
    unpaired='нет подтверждённой пары SYN и SYN-ACK', opening='нет пары SYN и SYN-ACK в начале',
    client_hello='нет полного ClientHello', server_hello='нет полного ServerHello',
    ssh='SSH вне выборки TLS',
    version_conflict='выбор TLS 1.3 без предложения клиента',
    short='менее 32 пакетов', slow_window='первые 32 пакета заняли больше пяти секунд',
    oversize='длина IP свыше 1500 байт', no_link='нет сопоставления с сокетом',
    no_owner='не подтверждён процесс', reused='повторное использование порта',
    ambiguous='несколько владельцев', missing_tcp='сокет без TCP в захвате',
    timeout='исчерпано время браузера', browser_failed='ошибка браузера',
    no_visit='нет визита', control_aborted='контроль прерван', capture='неподтверждённый захват или маршрут',
    sensor='непригодное окно сенсора', diagnostics='неполная диагностика Betty',
    unmatched='нет однозначного события службы', no_opening='нет полного наблюдения подключения',
    outside_opening='вне первого окна подключения',
    no_eligible_tcp='нет подходящих TCP', unversioned_browser='нет версии сенсора или группы браузера')


def version_conflict(client, server):
    """A positive contradiction only. Absent archived features are unknown."""
    return bool(client and server and client.get('state') == server.get('state') == 'parsed'
                and server.get('version') == '1.3' and client.get('offers_tls13') is False)


@dataclass(frozen=True)
class Candidate:
    number: int | None
    packets: int
    common: tuple
    windows: dict

    @property
    def shape(self):
        return self.windows[WINDOW][0]

    @property
    def reasons(self):
        why = self.windows[WINDOW][1]
        return self.common + ((why,) if why and why not in self.common else ())


def candidates(windows):
    """Include failed and short observations, even those with no initial window."""
    seen = set()
    for w in windows:
        problems = []
        if (w.get('sensor_version') != SENSOR_VERSION or w.get('purpose') != 'gateway'
                or w.get('adapter') != 'physical' or not w.get('filtered')):
            problems.append('incompatible')
        problems.extend(k for k in ('failed', 'missed', 'invalid', 'untracked', 'offloaded') if w.get(k))
        for peer in w['peers']:
            packets = defaultdict(list)
            for pkt in peer['packets']:
                if pkt['transport'] == 'tcp':
                    packets[pkt['flow_id']].append(pkt)
            for flow in peer['flows']:
                if flow['transport'] != 'tcp':
                    continue
                tcp = flow.get('tcp_progress') or {}
                number = tcp.get('connection')
                if tcp.get('continued') and number in seen:
                    continue
                seen.add(number)
                reasons = problems.copy()
                if peer.get('quality') == 'incomplete':
                    reasons.append('incomplete')
                if tcp.get('continued'):
                    reasons.append('continued')
                if not tcp.get('syns'):
                    reasons.append('no_syn')
                if not tcp.get('paired'):
                    reasons.append('unpaired')
                for k, why in [('hello_features', 'client_hello'), ('server_features', 'server_hello')]:
                    if (tcp.get(k) or {}).get('state') != 'parsed':
                        reasons.append(why)
                if version_conflict(tcp.get('hello_features'), tcp.get('server_features')):
                    reasons.append('version_conflict')
                sample = packets[flow['flow_id']]
                yield Candidate(number, len(sample), tuple(dict.fromkeys(reasons)),
                                {width: qualified(sample, width) for width in WIDTHS})


def decision(candidate, *more, **fields):
    reasons = list(dict.fromkeys([*(candidate.reasons if candidate else ()), *filter(None, more)]))
    eligible = []
    if candidate and not candidate.common and not any(more):
        eligible = [n for n, (shape, _) in candidate.windows.items() if shape is not None]
    return dict(connection=candidate.number if candidate else None,
                sampled=candidate.packets if candidate else 0, accepted=not reasons, reasons=reasons,
                widths=eligible, **fields)
