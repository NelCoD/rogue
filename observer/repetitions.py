"""Anonymous summaries of distinct outbound attempts. No inference about the cause."""
from collections import defaultdict
from typing import NamedTuple

MIN_ATTEMPTS = 3
WINDOWS = 3
WAIT_MS = 3000


class Attempt(NamedTuple):
    # These first two fields never enter a snapshot or serialized history.
    remote: bytes | int
    service: int | None
    event: str | None
    hello: bool


def describe(remote, service, row):
    tls = row.get('tls') or {}
    hello = tls.get('client') == 'client'
    event = None
    # Prefer the local end on ties. A reset following a FIN is not a second incident.
    ends = [(t, side, flag) for flag in ('fin', 'rst')
            for side, t in enumerate(row[flag + '_ms']) if t is not None]
    first = min(ends, default=None)
    up, down = row['payload']
    if row['legacy'] and row['limited']:
        return Attempt(remote, service, None, False)
    if (hello and tls['server'] == 'alert' and tls['delay_ms'] is not None
            and (first is None or tls['reply_ms'] <= first[0])):
        event = 'alert'
    elif not down and not row['approximate']:
        age = row.get('age_ms')
        if not row['paired'] and not up:
            if first and first[1:] == (1, 'rst'):
                event = 'syn_rst'
            elif first is None and age is not None and age >= WAIT_MS:
                event = 'syn_wait'
        elif row['paired'] and up:
            if first and first[1] == 1 and first[0] >= row['first_ms'][0]:
                event = 'data_' + first[2]
            elif first is None and age is not None and age - row['first_ms'][0] >= WAIT_MS:
                event = 'data_wait'
    return Attempt(remote, service, event, hello)


def rollup(previous, observations, excluded=()):
    """Keep up to two past cohorts by start window. Refresh continued attempts in place.

    Only emit groups with a matching event in this window. Pending observations
    expire unless seen again. An idle open connection has an unknown outcome.
    """
    cohorts = [{k: v for k, v in group.items() if v.remote not in excluded} for group in previous]
    cohorts.append({})
    current = {}
    fresh = set()
    for token, continued, node, fid, attempt in observations:
        if continued:
            cohort = next((group for group in cohorts[:-1] if token in group), None)
            if cohort is None:
                continue
        else:
            cohort = cohorts[-1]
        if not continued or cohort[token].event != attempt.event:
            fresh.add(token)
        cohort[token] = attempt
        current[token] = (node, fid)

    groups = defaultdict(list)
    for index, cohort in enumerate(cohorts):
        for token, attempt in cohort.items():
            groups[attempt.remote, attempt.service].append((token, attempt, index))
    result = []
    for group in groups.values():
        hits = defaultdict(list)
        for token, attempt, index in group:
            if attempt.event and (token in current or not attempt.event.endswith('_wait')):
                hits[attempt.event].append((token, attempt.hello, index))
        for event, entries in hits.items():
            if len(entries) < MIN_ATTEMPTS or not any(k in fresh for k, _, _ in entries):
                continue
            visible = [current[k] for k, _, _ in entries if k in current]
            if visible:
                result.append(dict(node=visible[0][0], event=event, count=len(entries),
                                   attempts=len(group), hellos=sum(h for _, h, _ in entries),
                                   windows=len(cohorts) - min(i for _, _, i in group),
                                   flows=sorted(fid for _, fid in visible)))
    result.sort(key=lambda item: (-item['count'], item['node'], item['event']))
    return tuple(cohorts[-(WINDOWS - 1):]), result, len(current)


def for_window(data, nodes):
    if 'repetitions' in data:
        return data['repetitions']
    # Previous formats did not keep ports, TLS or stable IDs. Use one window only.
    observations = ((object(), False, n, fid, describe(n, None, row))
                    for n, flows in nodes.items() if data['peers'][n-1]['quality'] != 'incomplete'
                    for fid, row in flows.items() if row['syns'] and not row['continued'])
    return rollup((), observations)[1]
