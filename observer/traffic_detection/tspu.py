"""Passive, conditional policy replay on the *outer* link. No action on the actual network.

Inputs are anonymous sensor measurements. The VPN name, scenario and success
of application requests are deliberately not inputs to a DPI decision.
"""
from collections import Counter, defaultdict
from statistics import median

VERSION = 5
CEILING = 16 * 1024
RATES = (130, 150)  # decimal kbit/s, historical Twitter measurement, not a global setting


class RateModel:
    """Independent byte token buckets for one TCP direction. No retransmission feedback."""
    def __init__(self):
        self.free = [float(CEILING)] * len(RATES)
        self.excess = [0.] * len(RATES)
        self.last = self.total = 0
        self.crossed_ms = None

    def add(self, size, age):
        elapsed = max(0, age - self.last) / 1e9
        self.last = age
        self.total += size
        if self.total > CEILING and self.crossed_ms is None:
            self.crossed_ms = round(age / 1e6, 2)
        for i, rate in enumerate(RATES):
            balance = min(CEILING, self.free[i] + elapsed * rate * 125) - size
            self.excess[i] += max(0, -balance)
            self.free[i] = max(0, balance)

    def report(self):
        return dict(crossed_ms=self.crossed_ms, excess=[round(n) for n in self.excess])


def stage(row):
    """Use only the first termination, and never call a local close a remote reset."""
    ends = [(t, side, flag) for flag in ('fin', 'rst')
            for side, t in enumerate(row[flag + '_ms']) if t is not None]
    first = min(ends, default=None)
    tls = row.get('tls') or {}
    hello = tls.get('client') == 'client' or (row.get('hello_features') or {}).get('state') == 'parsed'
    if not row['syns']:
        return 'midstream'
    if not row['paired']:
        phase, since = 'syn', 0
    elif not row['payload'][0]:
        return 'no_request'
    elif row['payload'][1]:
        ssh = row.get('ssh') or {}
        if ssh.get('identified'):
            return 'ssh_kexinit' if ssh['kexinit'] else 'ssh_identification'
        if hello and tls.get('server') == 'alert':
            return 'tls_alert'
        server = (row.get('server_features') or {}).get('state')
        if hello and server == 'retry':
            return 'hello_retry_request'
        if hello and server == 'parsed':
            return 'server_hello'
        if hello and tls.get('server') == 'server':
            return 'server_header'
        return 'response'
    else:
        phase, since = ('hello' if hello else 'data'), row['first_ms'][0]
    if first:
        if first[1] == 0:
            return 'local_close'
        if first[0] >= since:
            return phase + '_' + first[2]
    if (row.get('age_ms') or 0) - since >= 3000:
        return phase + '_waiting'
    return 'unfinished'


def in_scope(window):
    return (window.get('adapter') == 'physical' and window.get('purpose') == 'gateway'
            and bool(window.get('filtered')))


def inspect(windows, *, interrupted=False):
    """One filtered run. Keep final cumulative states once, regardless of minute boundaries."""
    counts, stages, udp = Counter(), Counter(), Counter()
    latest, invalid = {}, set()
    samples = defaultdict(Counter)
    activity = defaultdict(list)
    incomplete_peer = False
    for w in windows:
        if not in_scope(w):
            counts['out_of_scope'] += 1
            continue
        bad = any(w.get(k) for k in ('failed', 'missed', 'invalid', 'untracked'))
        counts['excluded' if bad else 'usable'] += 1
        counts['missed'] += w['missed']
        counts['offloaded'] += w['offloaded']
        counts['unknown_length'] += w['unknown_length']
        if not bad:
            for field in ('packets', 'sent', 'received', 'resets'):
                counts[field] += w[field]
            counts['series'] += len(w.get('repetitions', []))
        for peer in w['peers']:
            incomplete_peer |= peer['quality'] == 'incomplete'
            for flow in peer['flows']:
                row = flow.get('tcp_progress')
                if row and row.get('connection') and w.get('run'):
                    key = (w['run'], row['connection'])
                    if bad or peer['quality'] == 'incomplete':
                        invalid.add(key)
                    else:
                        # The epoch is large enough for sub-microsecond float
                        # errors to flip an inclusive burst threshold.
                        origin_us = round(w['utc']*1_000_000) + round(row['origin_ms']*1000)
                        # The opening check compares UTC with the original
                        # command timestamp. Keep that clock unquantized.
                        latest[key] = (w['utc'] + row['origin_ms']/1000, origin_us, row)
                        # Interval counters, unlike the TCP state, are additive.
                        up = row['interval']['directions'][0]
                        samples[key].update(up.get('data_ack', {}))
                        if all(row['progress']):
                            activity[key].extend((w['utc']+t, a, b) for t, a, b in flow.get('activity', []))
                elif bad or peer['quality'] == 'incomplete':
                    continue
                elif flow['transport'] == 'udp':
                    counts['udp_windows'] += 1
                    for k, n in flow.get('quic_initial', {}).items():
                        udp['quic_' + k] += n
                    wire = flow.get('udp_observation') or flow.get('udp_handshakes', {})
                    if 'outgoing' in wire:
                        counts['outgoing_datagrams'] += wire['outgoing']
                    else:
                        counts['sampled_udp_windows'] += 1
                    if wire.get('status') != 'observed':
                        counts['partial_udp'] += 1
                    if 'linked_exchange' in wire.get('signals', {}).values():
                        counts['linked_udp_windows'] += 1
                    for name, strength in wire.get('signals', {}).items():
                        udp[name + '_' + strength] += 1
                else:
                    counts['legacy_tcp_windows'] += 1
    details, shapes, acks = [], defaultdict(list), []
    ack = Counter()
    for key, (origin, origin_us, row) in latest.items():
        if key in invalid:
            continue
        state = stage(row)
        if state in ('ssh_identification', 'ssh_kexinit'):
            counts['ssh_identified'] += 1
            counts['ssh_kexinit'] += int(state == 'ssh_kexinit')
        ack.update(samples[key])
        stages[state] += 1
        counts['connections'] += 1
        counts['new' if row['syns'] else 'midstream'] += 1
        tls = row.get('tls') or {}
        profile = row.get('hello_features') or {}
        # A visible header in an older capture can be positive evidence, but
        # only a complete ClientHello can support a negative conclusion.
        sni = True if tls.get('server_name_extension') is True else None
        parsed = profile.get('state') == 'parsed'
        if parsed or tls.get('client') == 'client':
            counts['hello'] += 1
            if parsed:
                counts['parsed'] += 1
                sni = profile['sni']
                counts['parsed_sni'] += int(sni)
                for field in ('ech_extension', 'offers_h2', 'offers_tls13'):
                    counts[field] += int(profile[field])
                first_byte = profile.get('at_ms', row['first_ms'][0])
                if profile.get('sni_group') and first_byte is not None:
                    counts['grouped'] += 1
                    shapes[key[0], profile['sni_group']].append(origin_us + round(first_byte * 1000))
            counts[{True: 'sni', False: 'no_sni', None: 'unknown_sni'}[sni]] += 1
        server = row.get('server_features') or {}
        if server.get('state') == 'parsed':
            counts['parsed_server'] += 1
            counts['selected_tls13'] += int(server.get('version') == '1.3')
        item = dict(connection=key[1], stage=state, age_ms=row['age_ms'], origin_utc=origin,
                    syns=row['syns'], paired=row['paired'], tls=tls or None, server_hello=server or None,
                    syn_rtt_ms=row['syn_rtt_ms'], hello=profile or None, ssh=row.get('ssh'), resets=row['resets'],
                    zero=row['zero'], payload=row['payload'], directions=[], ack=ack_summary(samples[key]))
        for side, progress in enumerate(row['progress']):
            if not progress:
                item['directions'].append(None)
                continue
            prefix = ('up_', 'down_')[side]
            n = progress['unique']
            counts[prefix + 'measured'] += 1
            counts[prefix + 'unique'] += n
            counts[prefix + 'overlap'] += progress['overlap']
            if progress['longest_ms'] >= 1000:
                counts[prefix + 'stalls'] += 1
            if side == 0 and n:
                acks.append(progress['longest_ms'])
            rate = (row.get('rate_model') or [None, None])[side]
            if rate:
                counts[prefix + 'rate_measured'] += 1
                for kb, excess in zip(RATES, rate['excess']):
                    counts[prefix + 'above_' + str(kb)] += excess
            item['directions'].append(dict(**progress, rate=rate))
            if side and n > CEILING:
                counts['past_16k'] += 1
                # A warm connection can refute a hard lifetime ceiling, but
                # we cannot locate its actual first 16 KiB inside the capture.
                if row['paired']:
                    counts['past_16k_cold'] += 1
                    counts['above_16k'] += n - CEILING
        if row['paired'] and row['progress'][1]:
            counts['cap_measured'] += 1
        first, up = row.get('first_segment'), row['progress'][0]
        if first and up and up['unique'] > first:
            counts['after_first'] += 1
            counts['after_first_bytes'] += up['unique'] - first
            if up['confirmed'] > first:
                counts['ack_beyond_first'] += 1
            elif (up['confirmed'] == first and up['wait_ms'] >= 3000 and not any(row['zero'])
                  and not any(row['resets']) and not any(t is not None for t in row['fin_ms'])):
                counts['ack_stuck_first'] += 1
        if all(row['payload']) and max(row['last_ms']) - min(row['first_ms']) >= 60000:
            counts['long_bidirectional'] += 1
        details.append(item)
    # A sensitivity check. Equal visible name within this run, no persistent fingerprint.
    for starts in shapes.values():
        starts.sort()
        for limit in (350, 400):
            hits = sum(all(b-a <= limit*1000 for a, b in zip(starts[i-3:i], starts[i-2:i+1]))
                       for i in range(3, len(starts)))
            counts['burst_' + str(limit)] += hits
        counts['four_per_minute'] += sum(b-a <= 60_000_000 for a, b in zip(starts, starts[3:]))
    # Explicit counters prevent "no capture" from being mistaken for a negative result.
    scenarios = [
        dict(policy='ip_list', condition='if_gateway_listed', action='drop_from_syn',
             eligible=counts['new'], triggers=None),
        dict(policy='sni_list', condition='if_visible_name_listed', action='reset_or_drop_after_hello',
             eligible=counts['parsed_sni'], triggers=None),
        dict(policy='ech_extension', condition='extension_only_including_grease', action='drop_after_hello',
             eligible=counts['parsed'], triggers=counts['ech_extension']),
        dict(policy='quic_v1', condition='client_initial_v1', action='drop_datagram',
             eligible=None if counts['sampled_udp_windows'] else counts['outgoing_datagrams'],
             triggers=udp['quic_v1']),
        dict(policy='vpn_udp', condition='linked_exchange', action='drop_after_pair',
             eligible=counts['udp_windows'], triggers=counts['linked_udp_windows']),
        dict(policy='downstream_16k', condition='per_connection_from_start', action='discard_excess',
             eligible=counts['cap_measured'], triggers=counts['past_16k_cold'], bytes=counts['above_16k']),
        dict(policy='after_first_segment', condition='if_address_pair_selected',
             action='discard_later_client_data', eligible=counts['after_first'], bytes=counts['after_first_bytes'],
             contradicted=counts['ack_beyond_first'], waiting=counts['ack_stuck_first']),
        dict(policy='hello_burst', condition='same_visible_sni_if_network_and_profile_selected',
             action='hypothetical_freeze', eligible=counts['grouped'], triggers=counts['burst_400'],
             stricter=counts['burst_350'], per_minute=counts['four_per_minute']),
    ]
    for rate in RATES:
        scenarios.append(dict(policy='rate_' + str(rate), condition='per_direction_if_selected',
                              action='discard_excess',
                              eligible=counts['up_rate_measured'] + counts['down_rate_measured'],
                              bytes=counts['up_above_' + str(rate)] + counts['down_above_' + str(rate)]))
    gap = bool(interrupted or counts['excluded'] or counts['out_of_scope'] or incomplete_peer or invalid)
    for rule in scenarios:
        if gap:
            rule['partial'] = True
        if rule['policy'] in ('quic_v1', 'vpn_udp'):
            # A truncated frame may contain a recognizable QUIC header,
            # or we may still see a complete pair on a different datagram.
            # Preserve positive evidence without inferring a negative.
            rule['partial'] = bool(gap or counts['partial_udp'] or counts['sampled_udp_windows'])
        if not rule['eligible']:
            rule['evaluation'] = 'insufficient'
        elif 'triggers' in rule and rule['triggers'] is None:
            rule['evaluation'] = 'list_unknown'
        elif rule.get('triggers') or rule.get('bytes'):
            rule['evaluation'] = 'would_affect_observed_data'
        elif rule.get('partial'):
            rule['evaluation'] = 'insufficient'
        else:
            rule['evaluation'] = 'no_trigger_observed'
    quality = 'unavailable' if not counts['packets'] else 'partial' if gap else 'local'
    syn = [d['syn_rtt_ms'] for d in details if d['syn_rtt_ms'] is not None]
    return dict(model=VERSION, quality=quality, counts=dict(counts), stages=dict(stages), udp=dict(udp),
                activity=parallelism(activity, invalid),
                ack=ack_summary(ack),
                scenarios=scenarios, tcp=details, max_up_ack_ms=max(acks, default=None),
                median_syn_ms=median(syn) if syn else None)


def ack_summary(ack):
    def average(key, n):
        return round(ack[key]/ack[n]/1e6, 2) if ack[n] else None
    return dict(count=ack['count'], pairs=ack['pairs'], mean_ms=average('sum_ns', 'count'),
                jitter_ms=average('variation_ns', 'pairs'))


def parallelism(activity, invalid):
    """Describe data-bearing TCP connections even on an already-open gateway."""
    parallel, volume, gaps = Counter(), Counter(), []
    for key, series in activity.items():
        if key in invalid:
            continue
        last = None
        for t, up, down in series:
            parallel[key[0], t] += 1
            volume[key] += up + down
            if last is not None:
                gaps.append(round(t-last, 2))
            last = t
    if not parallel:
        return None
    return dict(active_bins=len(parallel), simultaneous_bins=sum(v >= 2 for v in parallel.values()),
                peak_flows=max(parallel.values()), max_gap_s=max(gaps, default=None),
                largest_share_pct=round(100*max(volume.values())/sum(volume.values()), 2))
