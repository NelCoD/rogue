"""Keep application observations, capture quality and counterfactuals separate."""
from collections import Counter, defaultdict
from datetime import datetime
import math
from statistics import median

from traffic_detection import tspu
import trial_opening

REPORT_VERSION = 10


def stats(values):
    values = sorted(x for x in values if x is not None)
    if not values:
        return None
    return dict(n=len(values), median=round(median(values), 2),
                p95=values[math.ceil(.95*len(values))-1], maximum=values[-1])


def schedule(run):
    """Timing of this instrument. Never subtract these samples from network latency."""
    starts = [e for e in run['events'] if 'at' in e and 'planned' in e]
    delay = [(e['planned']%2==0, round(1000*(e['at']-e['planned']),3)) for e in starts]
    bulk = {int(e['planned']//120):e for e in starts if e['name']=='bulk'}
    spacing = [round(1000*(e['at']-b['at']),3) for e in starts if e['name']=='loaded'
               and (b := bulk.get(int(e['planned']//120)))]
    return dict(version=run.get('scheduler_version',1),
                launch_ms=stats(v for _,v in delay),
                even_ms=stats(v for even,v in delay if even),
                other_ms=stats(v for even,v in delay if not even),
                bulk_spacing_ms=stats(spacing),
                poll_ms=stats(s.get('poll_ms') for s in run['samples']),
                loop_peak_ms=stats(peak for _,peak in run.get('loop_peaks', [])))


def header_cost(before, during, after, bulk):
    """Include setup in the overlap check and the complete latency to headers."""
    probes = (before, during, after)
    if not all('headers_at' in e and 'at' in e for e in probes):
        return None
    left = max(during['at'], bulk['headers_at'])
    right = min(during['headers_at'], bulk['end_at'])
    if right <= left:
        return None

    def delta(values):
        a, b, c = values
        return round(b-(a+c)/2, 2)

    through = [(e['headers_at']-e['at'])*1000 for e in probes]
    if any(n < 0 for n in through):
        return None
    phases = {k: delta([e[k] for e in probes]) for k in ('dns_ms','tcp_ms','tls_ms','ttfb_ms')
              if all(e.get(k) is not None for e in probes)}
    progress = during.get('bulk_read') or {}
    reads = [progress.get(k) for k in ('start','request','headers')]
    bytes_read = None
    if all(type(n) is int for n in reads) and 0 <= reads[0] <= reads[1] <= reads[2] <= bulk['received']:
        bytes_read = dict(setup=reads[1]-reads[0], waiting=reads[2]-reads[1], total=reads[2]-reads[0])
    return dict(control_ms=round((through[0]+through[2])/2, 2), loaded_ms=round(through[1], 2),
                before_ms=round(through[0], 2), after_ms=round(through[2], 2),
                delta_ms=delta(through), phases=phases, overlap_ms=round(1000*(right-left), 2),
                bytes_read=bytes_read)


def request_overlap(probe, other):
    """Application request lifetimes only. An idle open socket is not a request."""
    intervals = other.get('h2_batches') if other['name'] != 'duplex' else [other]
    if other['stage'] != 'done' or not intervals:
        return None
    bounds = [probe.get(k) for k in ('at','request_at','headers_at')]
    if any(v is None for v in bounds) or not bounds[0] <= bounds[1] <= bounds[2]:
        return None
    previous = 0
    totals = [0,0]
    for batch in intervals:
        start, end = batch.get('request_at'), batch.get('end_at')
        if start is None or end is None or not previous <= start <= end:
            return None
        previous = end
        for i in (0,1):
            totals[i] += max(0, min(end,bounds[i+1])-max(start,bounds[i]))
    return dict(setup_ms=round(1000*totals[0],3), waiting_ms=round(1000*totals[1],3))


def background_counts(pairs):
    """Denominators exclude absent jobs. Keep unknown timing distinct from zero overlap."""
    totals = {}
    for pair in pairs:
        for name, slots in pair['background'].items():
            bucket = totals.setdefault(name, {})
            for slot, periods in slots.items():
                item = bucket.setdefault(slot, dict(known=0, unknown=0, setup=0, waiting=0))
                if periods is None:
                    item['unknown'] += 1
                else:
                    item['known'] += 1
                    item['setup'] += int(periods['setup_ms'] > 0)
                    item['waiting'] += int(periods['waiting_ms'] > 0)
    return totals


def control_sensitivity(triples):
    """Keep both controls on the same cycles as the original paired estimate."""
    values = list(triples)
    if not values:
        return None
    return dict(n=len(values), vs_before_ms=round(median(b-a for a,b,c in values),2),
                vs_after_ms=round(median(b-c for a,b,c in values),2),
                control_shift_ms=round(median(c-a for a,b,c in values),2))


def under_load(events, *, scheduled=0):
    """Pair only same-origin 4 KiB probes in a cycle with a completed bulk transfer."""
    cycles = defaultdict(dict)
    needed = ('small', 'loaded', 'bulk', 'recover')
    rejected = []
    for cycle in range(scheduled):
        cycles[cycle] = {}
    extra = {int(e['planned']//120): e for e in events if e['name'] == 'parallel_loaded'}
    upload = {int(e['planned']//120): e for e in events if e['name'] == 'duplex'}
    interactive = next((e for e in events if e['name'] == 'interactive'), None)
    for e in events:
        if e['name'] in needed:
            cycles[int(e['planned']//120)][e['name']] = e
    pairs = []
    for cycle, rows in sorted(cycles.items()):
        missing = {key: rows[key]['stage'] if key in rows else 'missing'
                   for key in needed if key not in rows or rows[key]['stage'] != 'done'}
        if missing:
            rejected.append(dict(cycle=cycle+1, reason='incomplete', stages=missing))
            continue
        before, during, bulk, after = (rows[k] for k in needed)
        if (len({(r['site'], r['protocol']) for r in rows.values()}) != 1
                or not all(r['received'] == 4096 and r.get('ttfb_ms') is not None
                           for r in (before, during, after)) or bulk['received'] <= 4096):
            rejected.append(dict(cycle=cycle+1, reason='incompatible', stages={}))
            continue
        # Older samples only recorded task boundaries, which include setup
        # and socket shutdown. Do not equate that overlap with body transfer.
        precise = ('end_at' in bulk and 'request_at' in during
                   and 'headers_at' in bulk and 'headers_at' in during)
        if precise:
            left = max(during['request_at'], bulk['headers_at'])
            right = min(during['headers_at'], bulk['end_at'])
        else:
            left = max(during['at'], bulk['at'])
            right = min(r['at']+r['ms']/1000 for r in (during, bulk))
        # A historical task intersection can be setup alone. Only complete
        # HTTP request intervals provide evidence for the strict comparison.
        concurrent = extra.get(cycle)
        active_ms = None
        if not concurrent:
            group = 'unconfirmed' if scheduled and cycle >= 5 else 'base'
        elif concurrent['stage'] != 'done' or right <= left:
            group = 'unconfirmed'
        elif 'h2_batches' in concurrent:
            batches = concurrent['h2_batches']
            if batches and all('end_at' in b for b in batches):
                seconds = sum(max(0, min(b['end_at'], right)-max(b['request_at'], left)) for b in batches)
                active_ms = round(seconds*1000, 3)
            group = 'with_parallel' if active_ms else 'unconfirmed'
        elif (concurrent['at'] < right
              and concurrent['at'] + concurrent['ms']/1000 > left):
            group = 'task_parallel'
        else:
            group = 'unconfirmed'
        delta = during['ttfb_ms'] - median([before['ttfb_ms'], after['ttfb_ms']])
        wait_s = during['headers_at']-during['request_at'] if precise else 0
        covered = (right > left and left == during['request_at'] and right == during['headers_at']
                   if precise else None)
        share = round(100*max(0,right-left)/wait_s, 3) if wait_s > 0 else None
        other = (interactive, upload.get(cycle), concurrent)
        background = {event['name']: {k: request_overlap(rows[k],event) for k in ('small','loaded','recover')}
                      for event in other if event}
        pairs.append(dict(cycle=cycle+1, before_ms=before['ttfb_ms'], during_ms=during['ttfb_ms'],
                          after_ms=after['ttfb_ms'], delta_ms=round(delta, 2),
                          background=background,
                          to_headers=header_cost(before, during, after, bulk) if precise else None,
                          group=group, parallel_ms=active_ms, bulk_bytes=bulk['received'],
                          overlap='none' if right <= left else 'body' if precise else 'task',
                          overlap_ms=round(max(0, right-left)*1000, 3), wait_overlap_pct=share,
                          full_wait=covered))
    grouped = {kind: stats(p['delta_ms'] for p in pairs if p['overlap'] == 'body' and p['group'] == kind)
               for kind in ('base', 'with_parallel', 'task_parallel')}
    measured = [p for p in pairs if p['to_headers']]
    observed = [p for p in measured if p['to_headers']['bytes_read'] is not None]
    direct = [p for p in observed if p['to_headers']['bytes_read']['total'] > 0]
    while_waiting = [p for p in observed if p['to_headers']['bytes_read']['waiting'] > 0 and p['overlap']=='body']
    full = dict(delta_ms=stats(p['to_headers']['delta_ms'] for p in measured),
                phases={k:stats(p['to_headers']['phases'].get(k) for p in measured)
                        for k in ('dns_ms','tcp_ms','tls_ms','ttfb_ms')},
                counted=len(observed), receiving=len(direct), waiting=len(while_waiting),
                receiving_delta_ms=stats(p['to_headers']['delta_ms'] for p in direct),
                waiting_ttfb_delta_ms=stats(p['delta_ms'] for p in while_waiting))
    controls = dict(ttfb=control_sensitivity((p['before_ms'],p['during_ms'],p['after_ms'])
                                            for p in pairs if p['overlap']=='body'),
                    to_headers=control_sensitivity((h['before_ms'],h['loaded_ms'],h['after_ms'])
                                                  for h in (p['to_headers'] for p in measured)))
    return dict(cycles=pairs, delta_ms=stats(p['delta_ms'] for p in pairs if p['overlap'] == 'body'),
                controls=controls,
                grouped=grouped, background=background_counts(pairs), excluded=rejected, considered=len(cycles),
                full_wait_delta_ms=stats(p['delta_ms'] for p in pairs if p['full_wait']),
                to_headers=full,
                task_delta_ms=stats(p['delta_ms'] for p in pairs if p['overlap'] == 'task'))


def goodput(events):
    """Keep distinct body sizes separate. Include response latency, exclude handshake and teardown."""
    groups = defaultdict(list)
    for event in events:
        if (event['name'] not in ('bulk', 'upload') or event['stage'] != 'done'
                or 'request_at' not in event or 'end_at' not in event):
            continue
        seconds = event['end_at'] - event['request_at']
        size = event['sent'] if event['name'] == 'upload' else event['received']
        if size and seconds > 0:
            groups[event['name'], size].append(round(8e-6 * size / seconds, 2))
    return [dict(name=k, bytes=size, mbps=stats(samples)) for (k, size), samples in sorted(groups.items())]


def worker_lost(sample):
    """Only call after acquiring the worker lock. Do not overwrite the checkpoint."""
    return dict(sample, state='partial', stop_reason='worker_lost',
                capture=sample.get('capture') or 'worker_lost')


def history_entries(store, resolve_pending=None):
    """Share one view of a stopped worker between the main report and its ledger."""
    for saved in store.list():
        snapshot = None
        if resolve_pending and saved['state'] in ('running','reconnecting'):
            snapshot = resolve_pending(store.get(saved['id'])[0])
            saved = summarize(snapshot)
        yield saved, snapshot


def trial_mode(summary):
    if 'opening' not in summary:
        return 'active'
    return 'combined' if summary['opening'].get('browser_cycle') else 'reconnect'


def previous_for(current, summaries):
    """Same workload and start conditions, prefer the same VPN and route label."""
    def candidates():
        for item in summaries:
            if (item['utc'] >= current['utc'] or item['state'] != 'complete'
                    or item['version'] != current['version'] or item['profile'] != current['profile']
                    or item['planned'] != current['planned'] or item['attempted'] != item['planned']
                    or trial_mode(item) != trial_mode(current)):
                continue
            if (current.get('opening', {}).get('coverage') == 'observed'
                    and item['opening'].get('coverage') != 'observed'):
                continue
            yield item

    return max(candidates(), default=None, key=lambda x: (
        x['vpn']==current['vpn'],
        trial_opening.protocol(x.get('opening')) == trial_opening.protocol(current.get('opening')),
        x['label']==current['label'],
        (x.get('capture')=='counters_requested')==(current.get('capture')=='counters_requested'),
        x.get('schedule',{}).get('version',1)==current.get('schedule',{}).get('version',1),
        x['utc']))


def compare(current, previous):
    """Always replay both inputs with the same model. Keep unlike workloads separate."""
    def diff(a, b):
        return None if a is None or b is None else round(a-b, 2)

    def middle(x):
        return x['median'] if x else None

    if current['id'] == previous['id']:
        raise ValueError('Нужны два разных запуска.')
    issues = [key for key in ('profile', 'version', 'planned') if current[key] != previous[key]]
    if ('opening' in current) != ('opening' in previous):
        issues.append('reconnect')
    if bool(current.get('opening', {}).get('browser_cycle')) != bool(previous.get('opening', {}).get('browser_cycle')):
        issues.append('browser_cycle')
    for r in (previous, current):
        if r['state'] != 'complete' or r['attempted'] != r['planned']:
            issues.append('incomplete')
    sensors = [r.get('sensor_version') for r in (previous, current)]
    outer_reasons = []
    if any(r['dpi']['quality'] != 'local' for r in (previous, current)):
        outer_reasons.append('capture')
    if any(r['dpi']['counts'].get('offloaded') or r['dpi']['counts'].get('unknown_length')
           for r in (previous, current)):
        outer_reasons.append('segmentation')
    if sensors[0] != sensors[1] or sensors[0] is None:
        outer_reasons.append('sensor_version')
    outer = not outer_reasons
    result = dict(current=current['id'], previous=previous['id'], comparable=not issues,
                  different_context=[key for key in ('vpn','label') if current.get(key) != previous.get(key)],
                  sensor_versions=sensors, outer_reasons=outer_reasons,
                  reasons=sorted(set(issues)), outer_available=outer, cases={})
    if 'opening' in current and 'opening' in previous:
        protocols = [trial_opening.protocol(r['opening']) for r in (previous, current)]
        result['opening_protocols'] = protocols
        if protocols[0] != protocols[1]:
            result['different_context'].append('opening_protocol')
    if current['planned']:
        timings = [r.get('schedule', {}) for r in (previous, current)]
        result['scheduler_versions'] = [s.get('version') for s in timings]
        result['launch_ms'] = [middle(s.get('launch_ms')) for s in timings]
        result['bulk_spacing_ms'] = [middle(s.get('bulk_spacing_ms')) for s in timings]
        if len(set(result['scheduler_versions']))>1:
            result['different_context'].append('scheduler')
    if issues:
        return result
    pair = (previous, current)
    result['tasks_ok'] = [r['ok'] for r in pair]
    result['tasks_planned'] = current['planned']
    result['ttfb_ms'] = [middle(r['latency']['ttfb_ms']) for r in pair]
    result['ttfb_n'] = [(r['latency']['ttfb_ms'] or {}).get('n', 0) for r in pair]
    result['load_ms'] = [middle(r['load']['delta_ms']) for r in pair]
    result['to_headers_ms'] = [middle(r['load'].get('to_headers',{}).get('delta_ms')) for r in pair]
    for name in sorted(current['cases'].keys() & previous['cases'].keys()):
        a, b = current['cases'][name], previous['cases'][name]
        result['cases'][name] = dict(success=[b['success'], a['success']], n=[b['n'], a['n']],
                                     median_ttfb_delta_ms=diff(middle(a['ttfb_ms']), middle(b['ttfb_ms'])),
                                     median_time_delta_ms=diff(middle(a['elapsed_ms']), middle(b['elapsed_ms'])))
    result['load_delta_ms'] = diff(middle(current['load']['delta_ms']), middle(previous['load']['delta_ms']))
    if outer:
        result['outer_ack_delta_ms'] = diff(current['dpi']['ack']['mean_ms'], previous['dpi']['ack']['mean_ms'])
        result['outer_resets'] = [r['dpi']['counts'].get('resets', 0) for r in (previous, current)]
        if 'opening' in current:
            a, b = current['opening'], previous['opening']
            result['ready_delta_ms'] = diff(a.get('ready_ms'), b.get('ready_ms'))
            result['opening_coverage'] = [b['coverage'], a['coverage']]
            if a['coverage'] == b['coverage'] == 'observed':
                pair = (b, a)
                if all(o.get('tls_observed') for o in pair):
                    def first(o):
                        return next(f for f in o['connections'] if f['complete']
                                    and f['syn_ms'] + f['reply_ms'] <= o['ready_ms'])
                    result['hello_delay_delta_ms'] = diff(first(a)['delay_ms'], first(b)['delay_ms'])
                    result['sni_visible'] = [first(b)['sni'], first(a)['sni']]
                if all(o.get('ssh_observed') for o in pair):
                    def first_ssh(o):
                        return min(f['syn_ms'] + f['ssh_ms'] for f in o['connections'] if f['ssh_ms'] is not None)
                    result['ssh_kexinit_delta_ms'] = diff(first_ssh(a), first_ssh(b))
                result['opening_tcp'] = [len(o['connections']) for o in pair]
                result['first_syn_delta_ms'] = diff(a['first_syn_ms'], b['first_syn_ms'])
                result['roles'] = [[e['role'] for e in o['diagnostics']['events']
                                    if e['connection'] is not None]
                                   if o['diagnostics']['state'] == 'available' else None for o in pair]
                if all(o.get('reference') for o in pair):
                    refs = [o['reference'] for o in pair]
                    if refs[0]['references_sha256'] == refs[1]['references_sha256']:
                        result['shapes'] = {k: [r[k] for r in refs] for k in
                                            ('n', 'possible_tunnel', 'aligned_tunnel', 'robust_tunnel', 'unstable')}
                if all(o.get('continuation') and o['continuation']['flows'] for o in pair):
                    result['later_largest_pct'] = [max(f['share_pct'] for f in o['continuation']['flows'])
                                                   for o in pair]
    return result


def traffic_timeline(run):
    """Align the clocks at trial start. Do not assign adapter bytes to an individual request."""
    timeline = []
    for window in run['windows']:
        usable = (tspu.in_scope(window)
                  and not any(window.get(k) for k in ('failed','missed','invalid','untracked'))
                  and not any(p.get('quality')=='incomplete' for p in window['peers']))
        start = window['utc'] - run['utc']
        row = dict(start_s=round(start, 3), seconds=round(window['seconds'], 3), usable=usable,
                   missed=window['missed'], packets=window['packets'])
        if usable:
            samples = Counter()
            pauses = []
            for peer in window['peers']:
                for flow in peer['flows']:
                    delta = (flow.get('tcp_progress') or {}).get('interval')
                    if not delta:
                        continue
                    up = delta['directions'][0]
                    samples.update(up.get('data_ack', {}))
                    if up.get('ack_ms') is not None:
                        pauses.append(up['ack_ms'])
            row.update(sent=window['sent'], received=window['received'], resets=window['resets'],
                       ack=tspu.ack_summary(samples), max_ack_ms=max(pauses, default=None))
        timeline.append(row)
    return timeline


def incidents(run, timeline):
    """Same-resource recovery and concurrent outer activity, without assigning causation."""
    events = sorted(run['events'], key=lambda e: e['at'])
    result = []
    for event in events:
        if 'error' not in event:
            continue
        begin = event['at']
        end = begin + event['ms']/1000
        incident = {k: event[k] for k in ('at', 'name', 'stage', 'error', 'site', 'ms')}
        if 'status' in event:
            incident['http_status'] = event['status']
        if event['stage'] == 'dns':
            # Distinguish the resolver transport from the intended HTTP/TLS test.
            tcp = event['protocol'] == 'dns_tcp'
            incident['dns_transport'] = 'tcp' if tcp else 'udp'
            same = [e for e in events if e['site'] == event['site'] and e.get('dns_ms') is not None
                    and (e['protocol'] == 'dns_tcp') == tcp]
        else:
            same = [e for e in events if e['name'] == event['name'] and e['site'] == event['site']
                    and e['protocol'] == event['protocol'] and e['stage'] == 'done']
        incident['previous_ok_at'] = max((e['at'] for e in same if e['at']+e['ms']/1000 <= begin),
                                         default=None)
        incident['next_ok_at'] = next((e['at'] for e in same if e['at'] >= end), None)
        incident['windows'] = []
        interior = []
        for i, (w, segment) in enumerate(zip(run['windows'], timeline)):
            start = w['utc'] - run['utc']
            if start >= end or start+w['seconds'] <= begin:
                continue
            incident['windows'].append(i+1)
            if segment['usable']:
                # Count only complete interior seconds. Edge activity could
                # belong entirely to unrelated requests before/after the test.
                interior.extend(values for t, values in enumerate(w['series'])
                                if begin <= start+t and start+t+1 <= end and t+1 <= w['seconds'])
        if interior:
            incident['outer'] = dict(seconds=len(interior), sent=sum(x for x, _ in interior),
                                     received=sum(y for _, y in interior))
        result.append(incident)
    return result


def summarize(run):
    result = {k: run[k] for k in ('id', 'utc', 'version', 'profile', 'seconds', 'planned', 'label',
                                   'vpn', 'state', 'stop_reason', 'capture', 'duration')}
    result['report_version'] = REPORT_VERSION
    result['schedule'] = schedule(run)
    versions = {w.get('sensor_version') for w in run['windows']}
    result['sensor_version'] = next(iter(versions)) if len(versions)==1 else None
    result['timeline'] = traffic_timeline(run)
    result['incidents'] = incidents(run, result['timeline'])
    events = run['events']
    ok = [e for e in events if e['stage'] == 'done']
    result.update(attempted=len(events), ok=len(ok), sent=sum(e['sent'] for e in events),
                  received=sum(e['received'] for e in events),
                  completed=sum(e['completed'] for e in events),
                  errors=dict(Counter(e['name'] + '/' + e['stage'] + '/' + e['error']
                                      for e in events if 'error' in e)))
    result['latency'] = {k: stats(e.get(k) for e in ok)
                         for k in ('dns_ms', 'tcp_ms', 'tls_ms', 'ttfb_ms', 'quic_ms')}
    result['latency']['interactive_ms'] = stats(
        v for e in events if e['name'] == 'interactive' for v in e.get('responses_ms', []))
    result['protocols'] = {p: [sum(e['protocol'] == p for e in ok), sum(e['protocol'] == p for e in events)]
                           for p in sorted({e['protocol'] for e in events})}
    result['cases'] = {}
    for case in sorted({e['name'] for e in events}):
        rows = [e for e in ok if e['name'] == case]
        result['cases'][case] = dict(success=len(rows), n=sum(e['name'] == case for e in events),
                                     ttfb_ms=stats(e.get('ttfb_ms') for e in rows),
                                     elapsed_ms=stats(e['ms'] for e in rows))
    result['counter_delta'] = {}
    snapshots = run['samples']
    for kind in ('vpn', 'nic'):
        rows = [s.get(kind) for s in snapshots]
        if len(rows) >= 2 and all(rows) and all(min(y-x for x, y in zip(a, b)) >= 0
                                               for a, b in zip(rows, rows[1:])):
            result['counter_delta'][kind] = [y-x for x, y in zip(rows[0], rows[-1])]
    result['socket_changes'] = sum(s.get('changed', 0) for s in snapshots)
    result['sockets'] = stats(s.get('sockets') for s in snapshots)
    span = run['duration'] if run['state']=='complete' else run['seconds']
    result['load'] = under_load(events, scheduled=int(span//120) if run['planned'] else 0)
    if run['state']=='running':
        # A future recovery probe is not a failed control.
        result['load']['excluded'] = [e for e in result['load']['excluded'] if e['cycle']*120 <= span]
        result['load']['considered'] = len(result['load']['cycles']) + len(result['load']['excluded'])
    result['slow_dns'] = [dict(at=e['at'], ms=e['dns_ms'], site=e['site'])
                          for e in events if e.get('dns_ms', 0) >= 1000]
    result['goodput'] = goodput(ok)
    result['dpi'] = tspu.inspect(run['windows'], interrupted=bool(run['capture']))
    if 'reconnect' in run:
        result['opening'] = trial_opening.opening(run['reconnect'], result['dpi'])
        if run['state'] in ('reconnecting', 'running') and not run['windows']:
            result['opening']['coverage'] = 'pending'
        if run['state'] == 'complete':
            from trial_audit import opening_reference
            result['opening']['reference'] = opening_reference(run['windows'], result['opening'])
            if run['profile'] != 'connect':
                result['opening']['continuation'] = trial_opening.continuation(run['windows'], result['dpi'])
    result['conclusions'] = conclusions(result, events)
    return result


def conclusions(result, events):
    notes = []
    if result['state'] == 'reconnecting':
        return ['Идёт локальное переподключение Betty. Не запускайте второй замер.']
    if 'opening' in result:
        notes.extend(trial_opening.conclusions(result['opening']))
    if result['state'] == 'running':
        notes.append('Промежуточный снимок. Внешние пакеты учтены только за закрытые окна.')
    elif result['state'] != 'complete':
        notes.append('Запись неполная. Причина — ' + (result['stop_reason'] or result['state']) + '.')
        if result['stop_reason']=='worker_lost':
            notes.append('Процесс измерения больше не держит блокировку. Показана последняя контрольная '
                         'точка. Проверьте текущий маршрут командой check без переподключения.')
    if result['state'] != 'running' and result['attempted'] < result['planned']:
        notes.append('Часть плана не выполнена. Не учитываем её как успех или сетевой отказ.')
    if any(e.get('unexpected') for e in events):
        notes.append('Есть ошибки инструмента. Проверьте тип исключения до интерпретации сети.')
    if result['errors']:
        failures = Counter(e['stage'] for e in result['incidents'])
        if failures['dns']:
            notes.append(f"До подключения к сайту не завершились запросы DNS ({failures['dns']}). "
                         "Такие пробы не проверили TLS или QUIC.")
        if any(e['error'] == 'http_status' for e in result['incidents']):
            notes.append('Есть ответы HTTP с неожиданным кодом. Проверить ресурс и ожидаемый статус.')
        if any(e['name'] == 'loaded' for e in result['incidents']) and not result['load']['delta_ms']:
            notes.append('Проба под нагрузкой не завершилась. Разница задержек для 4 КиБ недоступна.')
        active = sum(all(e.get('outer', {}).get(k) for k in ('sent', 'received'))
                     for e in result['incidents'])
        if active:
            notes.append(f'Во время части неуспешных проб ({active}) наблюдался двусторонний '
                         'обмен со шлюзом. Принадлежность этих пакетов запросу неизвестна.')
    if result['socket_changes']:
        notes.append('Состав TCP-соединений к шлюзу менялся. Причину по списку сокетов установить нельзя.')
    if result['slow_dns']:
        slow = result['slow_dns']
        peak = round(max(e['ms'] for e in slow))
        notes.append(f"Ответов DNS с задержкой от секунды — {len(slow)}. Самый долгий занял {peak} мс.")
    vpn = result['counter_delta'].get('vpn')
    if result['planned'] and vpn and vpn[1] > 2 * result['received'] and vpn[1] > 1024**2:
        notes.append('На адаптере VPN получено более чем вдвое больше данных, чем в завершённых ответах '
                     'сценария. В разницу входят фоновые соединения и служебный трафик.')
    for key, title in [('delta_ms', 'во время приёма большого ответа'),
                       ('task_delta_ms', 'при пересечении задач (границы тела ответа неизвестны)')]:
        load = result['load'][key]
        if load:
            delta = f"{load['median']:+.1f}".replace('.', ',')
            notes.append(f"Изменение TTFB для 4 КиБ {title} относительно двух контрольных запросов "
                         f"{delta} мс по медиане (n={load['n']}).")
    header = result['load']['to_headers']
    strict = result['load']['full_wait_delta_ms']
    if result['load']['delta_ms'] and strict != result['load']['delta_ms']:
        if strict:
            ms = f"{strict['median']:+.1f}".replace('.', ',')
            notes.append(f"Если оставить лишь полное пересечение ожидания с загрузкой, "
                         f"медиана изменения TTFB составит {ms} мс (n={strict['n']}).")
        else:
            notes.append("Ни одна большая загрузка не охватила всё ожидание заголовков малой пробы.")
    if full := header['delta_ms']:
        change = f"{full['median']:+.1f}".replace('.', ',')
        notes.append(f"С учётом DNS, TCP и TLS изменение времени до заголовков составило {change} мс "
                     f"по медиане (n={full['n']}). В расчёт входят и пересечения на этапе подключения.")
    if header['counted']:
        notes.append(f"В {header['receiving']} из {header['counted']} измеренных интервалов до заголовков "
                     f"Observer читал тело большого ответа. После отправки малого запроса до его заголовков "
                     f"таких интервалов было {header['waiting']}.")
    groups = result['load']['grouped']
    if groups['base'] and groups['with_parallel']:
        base, extra = groups['base'], groups['with_parallel']
        low = f"{base['median']:+.1f}".replace('.', ',')
        high = f"{extra['median']:+.1f}".replace('.', ',')
        notes.append(f"Без группы из четырёх запросов HTTP/2 медиана изменения TTFB составила {low} мс "
                     f"(n={base['n']}), при пересечении с этой группой {high} мс (n={extra['n']}). "
                     "Группы шли последовательно, фоновая нагрузка могла меняться.")
    control = {int(e['planned']//120) for e in events if e['name'] == 'control' and e['stage'] == 'done'}
    h3 = [e for e in events if e['name'] == 'quic' and int(e['planned']//120) in control]
    if h3:
        n = sum(e['stage'] == 'done' for e in h3)
        notes.append(f'Успешные пробы HTTP/3 внутри VPN при рабочем HTTP/2 к тому же ресурсу — {n} из {len(h3)}.')
    big = [e for e in events if e['name'] == 'bulk' and e['stage'] == 'done']
    if big:
        notes.append(f'Получены целые ответы до {max(e["received"] for e in big)//1024} КиБ через туннель.')
    failed = [e for e in events if e.get('expected', 0) > 32768 and
              e['stage'] == 'body' and 12288 <= e['received'] <= 20480]
    if len(failed) >= 2:
        notes.append('Несколько ответов приложения прервались около 16 КиБ. Проверить сервер и внешний канал отдельно.')
    dpi = result['dpi']
    cnt = Counter(dpi['counts'])
    if dpi['quality'] == 'unavailable' and (result['state'] != 'running' or result['capture']):
        notes.append('Нет пригодных внешних пакетов. Вывод о видимости VPN для DPI недоступен.')
    else:
        if dpi['quality'] == 'partial':
            notes.append('Неполный захват. События в пропусках неизвестны.')
        if cnt['midstream']:
            notes.append(f'Внешних TCP-соединений без видимого исходного SYN — {cnt["midstream"]}. '
                         'Их рукопожатия неизвестны.')
        if cnt['ssh_identified']:
            notes.append(f"Внешних TCP с двумя строками версии SSH — {cnt['ssh_identified']}. "
                         f"Оба заголовка KEXINIT видны в {cnt['ssh_kexinit']}.")
        if cnt['past_16k']:
            notes.append(f'Внешних TCP-соединений с приёмом свыше 16 КиБ уникальных данных — {cnt["past_16k"]}. '
                         'Постоянный жёсткий предел на весь такой поток с этим несовместим.')
        if cnt['up_stalls'] or cnt['resets']:
            notes.append('Есть паузы ACK от секунды или RST. Сверить время, нулевые окна и события клиента.')
        if cnt['offloaded']:
            notes.append('Есть признаки объединения сегментов. Оценка скорости и размеров пакетов ограничена.')
        if cnt['burst_400']:
            notes.append('Есть серия ClientHello с одинаковым видимым именем. Профиль и списки оператора неизвестны.')
        if cnt['ack_stuck_first']:
            notes.append('ACK остановились после первого сегмента. Проверить повторы, маршрут и журнал шлюза.')
        if cnt['unknown_length']:
            notes.append('Из-за сегментов без длины часть оценок уникальных байтов недоступна.')
        if cnt['partial_udp']:
            notes.append('Не все датаграммы UDP доступны целиком. Отрицательный результат ненадёжен.')
    notes.append('Один маршрут не устанавливает причину ограничений или вероятность распознавания VPN оператором.')
    return notes


def brief(r):
    """Small, reproducible Codex view. Never include a hostname or a raw fingerprint."""
    data = {k:r[k] for k in ('id','utc','version','report_version','sensor_version','profile','seconds',
                             'duration','planned','attempted','ok','completed','state','stop_reason','vpn',
                             'capture','socket_changes','protocols','latency','schedule')}
    data['failures'] = dict(Counter(item['stage'] for item in r['incidents']))
    data['failure_types'] = dict(Counter(item['error'] for item in r['incidents']))
    load = r['load']
    data['load'] = {k:load[k] for k in ('considered','delta_ms','full_wait_delta_ms','task_delta_ms',
                                        'grouped','background','controls','to_headers')}
    data['load']['excluded'] = dict(Counter(x['reason'] for x in load['excluded']))
    peak = max((x for x in load['cycles'] if x['to_headers']),
               key=lambda x:x['to_headers']['delta_ms'], default=None)
    if peak:
        data['load']['largest_header_delta'] = dict(cycle=peak['cycle'], **peak['to_headers'])
    dpi = r['dpi']
    data['dpi'] = {k:dpi[k] for k in ('model','quality','stages','activity','ack')}
    data['dpi']['counts'] = None
    data['dpi']['conditional'] = data['dpi']['partial_policies'] = None
    if dpi['quality']!='unavailable':
        data['dpi']['counts'] = {k:dpi['counts'].get(k,0) for k in
                                 ('packets','missed','excluded','offloaded','unknown_length','resets',
                                  'connections','midstream','new','past_16k','up_stalls','partial_udp',
                                  'ssh_identified','ssh_kexinit')}
        data['dpi']['conditional'] = {p['policy']:p['evaluation'] for p in dpi['scenarios']}
        data['dpi']['partial_policies'] = [p['policy'] for p in dpi['scenarios'] if p.get('partial')]
    if 'opening' in r:
        o = r['opening']
        opening = {k:o.get(k) for k in ('restored','coverage','first_syn_ms','ready_ms','verified_ms',
                                        'initial','observed','tls_observed','ssh_observed',
                                        'sni_absent','sni_visible','sni_unknown','sni_na')}
        connections = o['connections']
        opening.update(tcp=len(connections), later=sum(x['before_ready'] is False for x in connections)
                       if o.get('ready_ms') is not None else None,
                       parsed_hello_pairs=sum(x['client_state']==x['server_state']=='parsed' for x in connections),
                       hello_pairs=sum(x['complete'] for x in connections),
                       h2_offered=sum(x['offers_h2'] is True for x in connections),
                       selected_tls=dict(Counter(x['selected_tls'] or 'unknown' for x in connections
                                                 if x.get('protocol') != 'ssh')),
                       version_conflicts=sum(x['version_conflict'] for x in connections),
                       diagnostics=o['diagnostics']['state'])
        if opening['diagnostics']=='available':
            events = o['diagnostics']['events']
            ids = Counter(e.get('connection') for e in events)
            seen = Counter(f['connection'] for f in connections)
            opening['matched_roles'] = dict(Counter(e['role'] for e in events
                        if e.get('connection') is not None and ids[e['connection']]==seen[e['connection']]==1))
        if reference := o.get('reference'):
            opening['historical'] = {key:reference[key] for key in
                                      ('n','possible_tunnel','aligned_tunnel','robust_tunnel','unstable')}
        data['opening'] = opening
    return data


def render(r):
    local = datetime.fromtimestamp(r['utc']).astimezone().isoformat(timespec='seconds')
    lines = [f"Observer {r['id']} • {local} • {r['label']} • {r['profile']}",
             f"{r['state']}  {r['seconds']:.1f}/{r['duration']} с."]
    if r['planned']:
        lines += [f"Успешно {r['ok']}/{r['attempted']} задач из {r['planned']} по плану. "
                  f"Завершено запросов {r['completed']}.",
                  f"Данные приложения ↑ {r['sent']} Б  ↓ {r['received']} Б",
                  '  '.join(f'{k} {v[0]}/{v[1]}' for k, v in r['protocols'].items())]
    if o := r.get('opening'):
        lines.append('Подключение Betty • ' + o['coverage'])
        for f in o['connections'][:24]:
            if ssh := f.get('ssh'):
                lines.append(f"TCP {f['connection']}  SYN +{f['syn_ms']} мс  {f['stage']}  "
                             f"SSH клиент / сервер {ssh['client'].get('version', '—')} / "
                             f"{ssh['server'].get('version', '—')}  "
                             f"оба заголовка KEXINIT от SYN, мс {f['ssh_ms'] if f['ssh_complete'] else '—'}")
                continue
            delta = f['delay_ms'] if f['delay_ms'] is not None else '—'
            lines.append(f"TCP {f['connection']}  SYN +{f['syn_ms']} мс  {f['stage']}  "
                         f"ClientHello → ответ {delta} мс  TLS {f['selected_tls'] or '—'}  "
                         f"SNI {trial_opening.sni_text(f)}")
        for event in o['diagnostics']['events']:
            if event['connection'] is not None:
                lines.append(f"Betty · TCP {event['connection']} · {trial_opening.ROLE[event['role']]}")
    for k, v in r['latency'].items():
        if v:
            lines.append(f"{k}  медиана {v['median']}  p95 {v['p95']}  n={v['n']}")
    for error, n in r['errors'].items():
        lines.append(f'  {error} × {n}')
    for kind, (sent, received) in r['counter_delta'].items():
        lines.append(f"Адаптер {kind} со всеми приложениями ↑ {sent} Б  ↓ {received} Б")
    dpi = r['dpi']
    c = Counter(dpi['counts'])
    lines.append(f"Внешний канал  {dpi['quality']}  {r['capture'] or 'Packet Monitor'}")
    if dpi['quality'] != 'unavailable':
        lines.append(f"Пакеты {c['packets']}, пропущено {c['missed']}, исключено окон {c['excluded']}, "
                     f"RST {c['resets']}, TCP {c['connections']}, новых {c['new']}.")
        if c['new']:
            lines.append(f"ClientHello {c['hello']}, SNI видно {c['sni']}, без SNI {c['no_sni']}, "
                         f"неизвестно {c['unknown_sni']}, расширений ECH {c['ech_extension']}.")
        if c['cap_measured']:
            lines.append(f"Сценарий 16 КиБ с начала соединения применим к {c['cap_measured']}, "
                         f"порог пересекли {c['past_16k_cold']}.")
        ack = dpi.get('ack')
        if ack and ack['count']:
            lines.append(f"Данные ↑ → ACK  среднее {ack['mean_ms']} мс (n={ack['count']}), "
                         f"джиттер {ack['jitter_ms']} мс, макс. пауза {dpi['max_up_ack_ms']} мс.")
        if c['down_rate_measured']:
            lines.append(f"Модель 130/150 кбит/с ↓  сверх бюджета {c['down_above_130']}/{c['down_above_150']} Б.")
        if a := dpi.get('activity'):
            lines.append(f"Параллельные TCP в {a['simultaneous_bins']}/{a['active_bins']} активных секундных "
                         f"интервалов. Крупнейшее соединение передало {a['largest_share_pct']}% уникальных байтов.")
        if dpi['udp']:
            lines.append('UDP  ' + str(dpi['udp']))
    return '\n'.join(lines + ['• ' + line for line in r['conclusions']])
