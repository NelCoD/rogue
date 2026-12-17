"""Passive evidence from one flow of a lab packet capture. No endpoint or workload labels."""
from dataclasses import dataclass
import math
from statistics import median

DIRECTIONS = ('client_to_server', 'server_to_client')
WINDOW = 32
MAX_DISTANCE = 0.18
MARGIN_RATIO = 2 / 3


@dataclass(frozen=True)
class Profile:
    sizes: tuple
    directions: tuple
    times: tuple


@dataclass(frozen=True)
class Reference:
    transport: str
    kind: str
    profile: Profile


def profile(packets):
    """Use the first window only; the capture may start on a warm connection."""
    window = packets[:WINDOW]
    sizes = {direction: [] for direction in DIRECTIONS}
    times = []
    order = []
    for packet in window:
        direction = packet.get('direction')
        size = packet.get('ip_bytes')
        time = packet.get('capture_elapsed_ns')
        if (direction not in sizes or type(size) is not int or not 20 <= size <= 65535
                or type(time) is not int or time < 0 or (times and time < times[-1])):
            return None
        sizes[direction].append(math.log2(size))
        times.append(time)
        order.append(direction)
    if min(map(len, sizes.values())) < 2:
        return None
    # Compare corresponding early packets per direction even when the two
    # captures have different numbers of packets or start after the handshake.
    lengths = tuple((values[:4], median(values)) for values in sizes.values())
    turns = sum(a != b for a, b in zip(order, order[1:]))
    directions = (len(sizes[DIRECTIONS[0]]) / len(window), turns / (len(window) - 1),
                  len(window) / WINDOW)
    gaps_ms = [(b - a) / 1e6 for a, b in zip(times, times[1:])]
    timing = (math.log2(1 + median(gaps_ms)), math.log2(1 + (times[-1] - times[0]) / 1e6))
    return Profile(lengths, directions, timing)


WEIGHTS = {'packet_sizes': .65, 'directions_and_count': .25, 'timing': .10}


def errors(a, b):
    sizes = {}
    for side, (first, m), (other, n) in zip(('up', 'down'), a.sizes, b.sizes):
        for i, (x, y) in enumerate(zip(first, other), 1):
            sizes[side + str(i)] = min(1, abs(x - y) / 3)
        sizes[side + '_median'] = min(1, abs(m - n) / 3)
    return dict(packet_sizes=sizes,
                directions_and_count={k: abs(x-y) for k, x, y in
                                      zip(('share', 'turns', 'count'), a.directions, b.directions)},
                timing={k: min(1, abs(x-y)/12) for k, x, y in zip(('gap', 'span'), a.times, b.times)})


def distance(a, b):
    parts = {k: sum(v.values())/len(v) for k, v in errors(a, b).items()}
    return sum(WEIGHTS[k]*v for k, v in parts.items()), parts


def decision(tunnel, web):
    if min(tunnel, web) > MAX_DISTANCE:
        return 'inconclusive', 'outside_reference_range'
    if tunnel == web or min(tunnel, web) > max(tunnel, web) * MARGIN_RATIO:
        return 'inconclusive', 'overlapping_reference_classes'
    return ('possible_tunnel' if tunnel < web else 'web_like'), 'matches_local_reference'


def behavioral_evidence(transport, packets, references):
    current = profile(packets)
    if current is None:
        return {'verdict': 'inconclusive', 'reason': 'invalid_or_short_window'}
    nearest = {}
    for reference in references:
        if reference.transport != transport:
            continue
        score, parts = distance(current, reference.profile)
        if reference.kind not in nearest or score < nearest[reference.kind][0]:
            nearest[reference.kind] = (score, parts)
    if set(nearest) != {'tunnel', 'web'}:
        return {'verdict': 'inconclusive', 'reason': 'missing_reference_class'}
    best = min(nearest, key=lambda kind: nearest[kind][0])
    _, parts = nearest[best]
    verdict, reason = decision(nearest['tunnel'][0], nearest['web'][0])
    return {'verdict': verdict, 'reason': reason,
            'distances': {kind: round(value[0], 5) for kind, value in nearest.items()},
            'nearest_components': {name: round(value, 5) for name, value in parts.items()}}


def inspect_capture(capture, references):
    """Apply the same rules to each flow. Missing historical byte evidence stays missing."""
    if capture.get('schema') not in ('rogue-packet-observation-v1', 'rogue-aligned-packet-v1', 'observer-host-v1'):
        raise ValueError('unsupported packet capture schema')
    flows = capture['flows']
    by_id = {flow['flow_id']: [] for flow in flows}
    if len(by_id) != len(flows):
        raise ValueError('duplicate flow ID')
    for packet in capture['packets']:
        if packet['flow_id'] not in by_id:
            raise ValueError('packet has unknown flow ID')
        by_id[packet['flow_id']].append(packet)
    decisions = []
    for flow in flows:
        transport = flow['transport']
        packets = by_id[flow['flow_id']]
        if transport not in ('udp', 'tcp') or any(p.get('transport') != transport for p in packets):
            raise ValueError('inconsistent flow transport')
        wire = flow.get('udp_handshakes') or {'status': 'unavailable', 'signals': {}}
        decision = {'flow_id': flow['flow_id'], 'transport': transport, 'packets': len(packets),
                    'udp_handshakes': wire}
        host_sample = capture.get('schema') == 'observer-host-v1' and capture.get('quality') == 'unverified'
        if (not host_sample and capture.get('quality') != 'no_known_capture_loss') or capture.get('phase_check') == 'unknown':
            decision.update(verdict='inconclusive', reason='incomplete_observation')
        else:
            shape = behavioral_evidence(transport, packets, references)
            decision.update(verdict=shape['verdict'], reason=shape['reason'], behavior=shape)
            signals = wire.get('signals', {}) if transport == 'udp' and wire.get('status') == 'observed' else {}
            if 'linked_exchange' in signals.values():
                decision.update(verdict='protocol_match', reason='linked_handshake')
            elif 'single_message' in signals.values():
                decision.update(verdict='possible_tunnel', reason='single_handshake_message')
        decisions.append(decision)
    return decisions
