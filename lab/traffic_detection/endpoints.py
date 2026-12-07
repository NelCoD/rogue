"""Passive, capture-scoped lab endpoint assessment. No host reputation or packet actions."""
import base64
from collections import Counter, defaultdict
import gzip
import hashlib
import io
from ipaddress import IPv4Address, IPv4Network
import json

from traffic_detection.classify import DIRECTIONS, inspect_capture
from traffic_detection.prefixes import starts, has_data
from traffic_detection.runtime import published_references

SCHEMA = 'rogue-lab-endpoint-v1'
PRIVATE = tuple(map(IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
MAX_CAPTURE = 32 * 1024 * 1024


def lab_address(value):
    address = IPv4Address(value)
    if not isinstance(value, str) or not any(address in net for net in PRIVATE):
        raise ValueError('expected an RFC 1918 lab destination')
    return str(address)


def unpack(observation):
    """Read the bounded metadata archive in a TUN report, never its derived decisions."""
    encoded = observation['metadata_gzip_base64']
    if len(encoded) > 2 * MAX_CAPTURE:
        raise ValueError('oversized capture')
    raw = base64.b64decode(encoded, validate=True)
    if hashlib.sha256(raw).hexdigest() != observation['sha256']:
        raise ValueError('capture digest mismatch')
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        data = stream.read(MAX_CAPTURE + 1)
    if len(data) > MAX_CAPTURE:
        raise ValueError('oversized capture')
    return json.loads(data)


def _tcp_shape(packets, *, exact=False):
    """After a verified cold start, approximate data-bearing packets on this lab link."""
    if sum(p['tcp_flags']['syn'] for p in packets) != 2:
        return None
    sizes = []
    for p in packets:
        end = p['capture_elapsed_ns']
        flags = p['tcp_flags']
        if flags['fin'] or flags['rst']:
            break
        if not flags['syn'] and has_data(p, exact):
            sizes.append(p['ip_bytes'] if p['direction'] == DIRECTIONS[0] else -p['ip_bytes'])
    # First client flight, first reply, then the next client packet. Boundaries
    # approximate TLS flights and can move under loss or segmentation.
    first_reply = next((i for i, v in enumerate(sizes) if v < 0), None)
    if not first_reply:
        return None
    resume = next((i for i in range(first_reply, len(sizes)) if sizes[i] > 0), None)
    if resume is None:
        return None
    opening = (sum(sizes[:first_reply]), -sum(sizes[first_reply:resume]), sizes[resume])
    tail = sizes[resume+1:]
    bulk = sum(abs(v) for v in tail if abs(v) >= 1024)
    before_bulk = next((i for i, v in enumerate(tail) if abs(v) >= 1024), len(tail))
    setup = tail[:before_bulk]
    turns = sum((a > 0) != (b > 0) for a, b in zip(setup, setup[1:]))
    # HTTP/2 polling can repeat (request, control frame, response). Counting
    # arbitrary adjacent pairs would misread the control frames as echoes.
    echoes = Counter()
    longest = run = 0
    last = None
    for i, (a, b) in enumerate(zip(tail, tail[1:])):
        if 80 <= a <= 512 and b < 0 and abs(a + b) <= 16:
            echoes[a, b] += 1
            run = run + 1 if last == (i-2, a, b) else 1
            last = (i, a, b)
            longest = max(longest, run)
    return dict(opening=opening, start=packets[0]['capture_elapsed_ns'],
                end=end, setup_turns=turns, large_ip_bytes=bulk,
                short_pairs=max(echoes.values(), default=0), consecutive_pairs=longest)


def _paired(shapes):
    for first, a in shapes.items():
        if a['large_ip_bytes'] < 16384 or a['setup_turns'] < 5:
            continue
        for second, b in shapes.items():
            if (b['large_ip_bytes'] or b['consecutive_pairs'] < 5 or
                    not a['start'] < b['start'] <= a['end'] + 100_000_000):
                continue
            if all(abs(x-y) <= 8 for x, y in zip(a['opening'], b['opening'])):
                return dict(rule='related_bulk_and_small_exchanges', flows=[first, second],
                            setup_turns=a['setup_turns'], large_ip_bytes=a['large_ip_bytes'],
                            short_pairs=b['short_pairs'])
    return None


def assess(capture, address=None, *, rules='v2'):
    """One full sensor run observes one client and one destination. Never pool slices."""
    if rules not in ('v1','v2'):
        raise ValueError('unknown endpoint rules')
    result = dict(schema=SCHEMA if rules=='v1' else 'rogue-lab-endpoint-v2',
                  lab_ipv4=lab_address(address) if address is not None else None,
                  action='observe_only', verdict='inconclusive', evidence=[])
    if ('phase_check' in capture or capture.get('quality') != 'no_known_capture_loss'
            or capture.get('kernel', {}).get('drops') != 0 or capture.get('stop_reason') != 'signal'
            or capture.get('excluded_by_limits') != 0 or capture.get('unparseable') != {}
            or (capture.get('schema') == 'rogue-aligned-packet-v1' and capture.get('drain_complete') is not True)
            or any(c.get('drain_complete') is not True for c in capture.get('checkpoints', []))):
        return dict(result, reason='partial_or_sliced_observation')
    rows = defaultdict(list)
    for p in capture['packets']:
        t, n = p['capture_elapsed_ns'], p['ip_bytes']
        seq = rows[p['flow_id']]
        if (type(t) is not int or not 0 <= t <= capture['capture_duration_ns']
                or (seq and t < seq[-1]['capture_elapsed_ns']) or p['direction'] not in DIRECTIONS
                or type(n) is not int or not (40 if p['transport'] == 'tcp' else 28) <= n <= 65535):
            raise ValueError('invalid packet metadata')
        seq.append(p)
    refs, digest = published_references()
    decisions = inspect_capture(capture, refs)
    result.update(references_sha256=digest, flows=len(decisions),
                  flow_verdicts=dict(Counter(d['verdict'] for d in decisions)))
    if not decisions or any(not rows[d['flow_id']] for d in decisions):
        return dict(result, reason='missing_packets')
    exact = False
    if rules=='v2':
        tcp = [p for p in capture['packets'] if p['transport']=='tcp']
        measured = [p for p in tcp if 'tcp_payload_bytes' in p]
        if len(measured) not in (0,len(tcp)):
            return dict(result, reason='partial_tcp_lengths')
        for p in measured:
            size=p['tcp_payload_bytes']
            if type(size) is not int or size<0 or p['ip_bytes']-size not in range(40,121,4):
                raise ValueError('invalid TCP payload length')
        exact=bool(measured)
        if tcp:
            result['tcp_lengths']='from_headers' if exact else 'legacy_ip_estimate'
    patterns = starts(capture, exact=exact)
    shapes, clusters = {}, defaultdict(dict)
    evidence = result['evidence']
    for d in decisions:
        fid = d['flow_id']
        packets = rows[fid]
        if d['transport'] == 'udp':
            wire = d['udp_handshakes']
            linked = [k for k in ('wireguard', 'openvpn', 'ikev2')
                      if wire.get('signals', {}).get(k) == 'linked_exchange']
            counts = Counter(p['direction'] for p in packets)
            if (linked and wire.get('status') == 'observed' and wire.get('inspected_datagrams') == len(packets)
                    and all(counts[side] >= 4 for side in DIRECTIONS)):
                evidence.append(dict(rule='linked_udp_and_exchange', flows=[fid], protocols=linked))
        elif patterns[fid] and all(p.get('tcp_flags') for p in packets):
            shape = _tcp_shape(packets, exact=exact)
            if shape:
                shapes[fid] = shape
                if d['verdict'] == 'possible_tunnel':
                    # Count distinct starts only, with a consistent initial server flight.
                    clusters[shape['opening'][1]][shape['start']] = fid
    pair = _paired(shapes)
    if pair:
        evidence.append(pair)
    for group in clusters.values():
        if len(group) >= 3 and len(group) * 3 >= 2 * len(decisions):
            evidence.append(dict(rule='repeated_tunnel_profile', flows=list(group.values())))
    if evidence:
        if result['flow_verdicts'].get('web_like'):
            return dict(result, verdict='review', reason='mixed_web_evidence')
        # Ordinary HTTP/2 event streams reproduce the entire pair, including
        # the repeated identical lengths. It cannot corroborate itself.
        if rules=='v2' and pair and len(evidence)==1:
            return dict(result, verdict='review', reason='also_seen_in_direct_http2')
        return dict(result, verdict='high_tunnel_evidence', reason='corroborated')
    if any(d['verdict'] in ('protocol_match', 'possible_tunnel') for d in decisions):
        return dict(result, verdict='review', reason='uncorroborated')
    return dict(result, reason='no_corroborated_signal')


def tun_block(block, *, rules='v2'):
    """The TUN runner reuses its private pre-NAT address across isolated fixtures."""
    from tun_compare.workload import LEFT
    observations = {'observation': block['observation']}
    observations.update({'https/' + k: v for k, v in block.get('https', {}).items()})
    results = {}
    seen = set()
    for label, observation in observations.items():
        capture = unpack(observation)
        sensor = capture['run_id']
        if not sensor.startswith(block['project'] + '-aligned-') or sensor in seen:
            raise ValueError('wrong project or repeated sensor')
        seen.add(sensor)
        results[label] = assess(capture, LEFT, rules=rules)
    return results
