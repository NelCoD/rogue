"""Join normalized diagnostics to the union of a capture's half-open UTC intervals."""
from bisect import bisect_right
from collections import defaultdict
from statistics import median
import math

from diagnostics import LANES

START = ('connected', 'reconnected')
STOP = ('connection_lost', 'disconnected')
SOURCES = ('client', 'gateway')
QUALITY = {'missing': 'нет данных', 'incomplete': 'неполные', 'unreliable': 'недостоверные',
           'available': 'есть данные'}
EPS = .0011  # journal timestamps and durations are truncated to milliseconds


def union(spans):
    result = []
    for a, b in sorted(spans):
        if b <= a:
            continue
        if result and result[-1][1] >= a:
            result[-1] = result[-1][0], max(result[-1][1], b)
        else:
            result.append((a, b))
    return result


def duration(spans):
    return sum(b-a for a, b in union(spans))


def intersections(left, right):
    left, right = union(left), union(right)
    i = j = 0
    while i < len(left) and j < len(right):
        a, b = left[i]
        c, d = right[j]
        if max(a, c) < min(b, d):
            yield max(a, c), min(b, d)
        if b <= d:
            i += 1
        else:
            j += 1


def clocks(logs, client, gateway, relevant):
    if not math.isfinite(client) or any(not math.isfinite(v) or abs(v) > 86400 for v in (client, gateway) if v is not None):
        raise ValueError('Поправка часов должна быть в пределах суток, в секундах.')
    anchors = defaultdict(lambda: defaultdict(set))
    for e in logs:
        if e.sid in relevant and not e.invalid and (
                (e.name in START and e.component == 'client') or
                (e.name == 'session_started' and e.component == 'gateway')):
            anchors[e.sid][e.component].add(e.end)
    offsets = [next(iter(pair['client']))+client-next(iter(pair['gateway'])) for pair in anchors.values()
               if len(pair['client']) == len(pair['gateway']) == 1]
    spread = max(offsets)-min(offsets) if offsets else None
    estimate = median(offsets) if offsets else None
    if gateway is not None:
        source = 'вручную'
    elif not offsets or spread > 2 or abs(estimate) > 86400:
        gateway = 0
        source = 'часы не сверены' if not offsets else 'противоречивые опоры'
    else:
        # Admission precedes ready. Don't "correct" a normal setup delay.
        gateway = estimate if abs(estimate) > .5 else 0
        source = 'оценка по допуску и готовности'
    return dict(client=client, gateway=gateway, source=source, anchors=len(offsets),
                estimate_s=estimate, spread_s=spread)


def session_ranges(logs, shift):
    """Client control events bound *candidate* sessions, never prove socket ownership."""
    ranges = {}
    open_sid = None
    for e in sorted((e for e in logs if e.component == 'client'), key=lambda e: e.end):
        at = e.end + shift
        if e.name in START and e.sid:
            begin = at - min(60, e.meta.get('duration_ms', 0)/1000)
            if open_sid and open_sid != e.sid:
                ranges[open_sid][1] = begin
            ranges[e.sid] = [begin, None]
            open_sid = e.sid
        elif e.name in STOP:
            sid = e.sid or e.previous or open_sid
            if sid in ranges and ranges[sid][1] is None:
                ranges[sid][1] = at
            if sid == open_sid:
                open_sid = None
    return ranges


def event_kind(e):
    if e.component == 'client':
        if e.name == 'disconnected' and e.reason == 'user_stop':
            return 'ручное отключение'
        if e.name == 'connection_lost':
            return 'непредвиденный разрыв'
        if e.name == 'disconnected':
            return 'отключение без подтверждения ручной команды'
        if e.name == 'connected':
            return 'подключение'
        if e.name == 'reconnected':
            return 'переподключение'
    return e.name


def summarize_source(rows, total, skipped, uncertain):
    chosen = [r for r in rows if r['selected']]
    valid = [r for r in chosen if not r['errors']]
    coverage = duration(span for r in valid for span in r['spans'])
    used = [r for r in valid if r['used']]
    lost = sum(r['meta'].get('lost', 0) for r in rows)
    omitted = sum(r['stats'].get(k, {}).get('rtt_skipped', 0) for r in chosen for k in LANES)
    if not rows:
        quality = 'missing'
    elif any(r['errors'] for r in rows) or uncertain:
        quality = 'unreliable'
    elif (coverage+EPS < total or lost or omitted or skipped or not used or
          any(r['partial'] or r['estimated_end'] or not r['session'] or
              not {'cpu_us','rss_kib','tcp_active','timing_precision'} <= r['stats'].keys() for r in chosen)):
        quality = 'incomplete'
    else:
        quality = 'available'
    def values(k):
        return [r['stats'][k] for r in used if k in r['stats']]

    def count(k):
        amounts = values(k)
        return sum(amounts) if amounts else None

    times = [r for r in used if 'cpu_us' in r['stats']]
    retrans = [r['stats'][k]['retrans'] for r in used for k in LANES if 'retrans' in r['stats'].get(k, {})]
    openings = [lane.get('headers_to_first_byte', lane.get('dial', {})) for r in used
                for lane in r['stats'].get('flow_open', {}).values()]
    measured = [o for o in openings if o.get('count') and 'sum_us' in o]
    n = sum(o['count'] for o in measured)
    lanes = {}
    for lane in LANES:
        channels = [r['stats'].get('channels',{}).get(lane,{}) for r in used]
        links = [r['stats'].get(lane,{}) for r in used]
        p95 = {k:max(c[k]['p95_us'] for c in channels if 'p95_us' in c.get(k,{}))/1000
               for k in ('headers_to_first_byte','dial','local_write','rate_wait','client_write','target_write','batch_write','queue_wait')
               if any('p95_us' in c.get(k,{}) for c in channels)}
        if any('rtt_p95_us' in l and l.get('samples') for l in links):
            p95['rtt'] = max(l['rtt_p95_us'] for l in links if 'rtt_p95_us' in l and l.get('samples'))/1000
        outcomes = defaultdict(int)
        for r in used:
            result = r['stats'].get('flow_end',{}).get(lane,{})
            for k, v in {**result, **result.get('aborted_reasons',{})}.items():
                if isinstance(v,int):
                    outcomes[k] += v
        lanes[lane] = dict(max_p95_ms=p95, outcomes=dict(outcomes),
                           open_peak=max((c['open_peak'] for c in channels if 'open_peak' in c), default=None))
    return dict(quality=quality, coverage_s=coverage, selected=len(chosen), used=len(used), lanes=lanes,
                partial=sum(r['partial'] for r in chosen), lost=lost, rtt_skipped=omitted,
                series=sorted({r['series'] for r in chosen}),
                cpu_pct=count('cpu_us') / (10000*sum(r['seconds'] for r in times)) if times else None,
                rss_mib=max(values('rss_kib'))/1024 if values('rss_kib') else None,
                tcp_peak=max(values('tcp_peak'), default=None), aborted=count('aborted_streams'),
                streams=count('tcp_streams'), retrans=sum(retrans) if retrans else None,
                open_ms=sum(o['sum_us'] for o in measured)/(1000*n) if n else None, open_n=n or None)


def pair_intervals(events, sessions):
    """Linear sweep within each session, after conflicting intervals have been excluded."""
    records = defaultdict(lambda: defaultdict(list))
    for i, r in enumerate(events, 1):
        if r['session'] and r['selected'] and not r['errors']:
            records[r['session']][r['source']].append((i,r))
    pairs = []
    for code, session in sessions.items():
        left, right = (records[code][source] for source in SOURCES)
        i = j = 0
        covered = []
        while i < len(left) and j < len(right):
            ci, c = left[i]
            gi, g = right[j]
            common = list(intersections(c['spans'],g['spans']))
            if common:
                pairs.append(dict(session=code, client=ci, gateway=gi, overlap_s=duration(common), spans=common))
                covered.extend(common)
            if c['utc'] <= g['utc']:
                i += 1
            else:
                j += 1
        session['common_s'] = duration(covered)
    return pairs


def join(windows, logs, client=0, gateway=None, series='auto'):
    """One event object, many window references. Totals never include fractional counts."""
    if series not in ('auto', 'minute', 'regular'):
        raise ValueError('Неизвестная серия')
    spans = [(w['utc'], w['utc']+w['seconds']) for w in windows]
    capture = union(spans)
    starts = [a for a, _ in capture]
    begin, end = capture[0][0], capture[-1][1]
    total = duration(capture)
    ranges = session_ranges(logs, client)
    relevant = {sid for sid, (a, b) in ranges.items() if a < end and (b is None or b > begin)}
    relevant.update(e.sid for e in logs if e.component == 'client' and e.sid and
                    (begin < e.end+client if e.seconds else begin <= e.end+client) and e.end+client-e.seconds < end)
    clock = clocks(logs, client, gateway, relevant)
    events = []
    aliases = {}

    def alias(sid):
        return aliases.setdefault(sid, 'S'+str(len(aliases)+1)) if sid else ''

    excluded = 0
    unlinked = defaultdict(set)
    for e in logs:
        at = e.end + clock[e.component]
        a = at - e.seconds
        if a >= end or at < begin:
            continue
        inside = at < capture[bisect_right(starts, at)-1][1]
        if e.seconds:
            lo, hi = max(0, bisect_right(starts,a)-1), bisect_right(starts,at)
            matches = list(intersections([(a, at)], capture[lo:hi]))
            if not matches:
                continue
        else:
            if not inside:
                continue
            matches = []
        if e.component == 'gateway' and e.sid and relevant and e.sid not in relevant:
            excluded += 1
            continue
        if not e.sid and not e.invalid:
            if e.mode:
                unlinked['mode'].add(e.mode)
            if e.build:
                unlinked[e.component].add(e.build)
            if e.peer_build:
                unlinked['gateway' if e.component == 'client' else 'client'].add(e.peer_build)
        covered = duration(matches)
        events.append(dict(utc=at, inside=inside, logged_utc=e.logged, name=e.name, kind=event_kind(e), source=e.component,
                           session=alias(e.sid), previous=alias(e.previous), mode=e.mode, reason=e.reason,
                           series=e.cadence if e.seconds else '', seconds=e.seconds, overlap_s=covered,
                           partial=bool(e.seconds and covered+EPS < e.seconds), spans=matches,
                           estimated_end=bool(e.seconds and 'end_unix_ms' not in e.stats),
                           stats=e.stats, meta=e.meta, errors=list(e.invalid), selected=False, used=False))
    for sid in sorted(relevant):
        alias(sid)
    events.sort(key=lambda r: r['utc'])
    # Pull build/mode context from outside the recording only for these exact session IDs.
    versions = defaultdict(lambda: defaultdict(set))
    for e in logs:
        if not e.sid or e.sid not in aliases:
            continue
        ver = versions[aliases[e.sid]]
        for k, v in (('mode', e.mode), (e.component, e.build),
                     ('gateway' if e.component == 'client' else 'client', e.peer_build)):
            if v:
                ver[k].add(v)
    sessions = {}
    visible = {r['session'] for r in events}
    for sid, code in aliases.items():
        ver = versions[code]
        if sid not in relevant and code not in visible:
            continue
        a, b = ranges.get(sid, (None, None))
        sessions[code] = dict(start=a, end=b, conflict=any(len(v)>1 for v in ver.values()),
                              **{k: sorted(ver[k]) for k in ('mode', *SOURCES)})

    groups = defaultdict(list)
    for r in events:
        if r['seconds']:
            groups[r['source'], r['session']].append(r)
    for group in groups.values():
        cadence = series
        if cadence == 'auto':
            cadence = 'minute' if any(r['series'] == 'minute' and not r['errors'] for r in group) else 'regular'
        last = None
        for r in sorted(group, key=lambda x: x['utc']-x['seconds']):
            if r['series'] != cadence:
                continue
            r['selected'] = True
            if last and r['utc']-r['seconds'] < last['utc']-EPS:
                if (r['utc'], r['seconds'], r['stats']) == (last['utc'], last['seconds'], last['stats']):
                    r['selected'] = False
                    r['duplicate'] = True
                    continue
                last['errors'].append('overlap')
                r['errors'].append('overlap')
            if not last or last['utc'] < r['utc']:
                last = r
    by_source = {k: [r for r in events if r['source'] == k] for k in SOURCES}
    skipped = getattr(logs, 'skipped', 0)
    summaries = {}
    for source, rows in by_source.items():
        uncertain = source == 'gateway' and clock['source'] == 'противоречивые опоры'
        # A session-less series may duplicate one of the identified sessions.
        # Do not add process counters from simultaneous sessions either.
        last = None
        for r in sorted((r for r in rows if r['selected']), key=lambda r:r['utc']-r['seconds']):
            if last and last['session'] != r['session'] and r['utc']-r['seconds'] < last['utc']-EPS:
                for entry in (last,r):
                    entry['errors'].append('ambiguous_session')
            if not last or last['utc'] < r['utc']:
                last = r
        for r in rows:
            if uncertain:
                r['errors'].append('clock')
            if sessions.get(r['session'], {}).get('conflict'):
                r['errors'].append('build/mode')
            r['used'] = r['selected'] and not (r['errors'] or r['partial'] or uncertain)
        summaries[source] = summarize_source(rows, total, skipped, uncertain)
    pairs = pair_intervals(events, sessions)
    common_s = duration(span for pair in pairs for span in pair['spans'])
    return dict(clock=clock, sessions=sessions, events=events, sources=summaries, common_s=common_s, pairs=pairs,
                unlinked={k:sorted(v) for k,v in unlinked.items()},
                skipped=skipped, duplicates=getattr(logs, 'duplicates', 0), excluded=excluded,
                capture_s=total, series=series)
