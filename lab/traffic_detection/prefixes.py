"""Check repeatability of cold TCP starts independently of the behavioral score."""
from collections import Counter, defaultdict
import gzip
import json


def has_data(packet, exact):
    return packet['tcp_payload_bytes'] > 0 if exact else packet['ip_bytes'] > 60


def starts(capture, *, exact=False):
    """Signed IP sizes on this IPv4 lab link. >60 is a proxy, not a payload parser."""
    packets = defaultdict(list)
    for packet in capture['packets']:
        packets[packet['flow_id']].append(packet)
    result = {}
    for flow in capture['flows']:
        fid = flow['flow_id']
        result[fid] = None
        rows = packets[fid]
        if (capture.get('quality') != 'no_known_capture_loss' or capture.get('drain_complete') is not True
                or capture.get('kernel', {}).get('drops') != 0 or capture.get('phase_check', 'valid') != 'valid'
                or flow['transport'] != 'tcp' or not rows or rows[0]['direction'] != 'client_to_server'):
            continue
        sizes = []
        syn_ack = False
        for i, packet in enumerate(rows):
            flags = packet.get('tcp_flags')
            direction = packet['direction']
            size = packet['ip_bytes']
            if (not flags or flags['fin'] or flags['rst'] or (i == 0 and (not flags['syn'] or flags['ack']))
                    or direction not in ('client_to_server', 'server_to_client')
                    or type(size) is not int or not 40 <= size <= 65535):
                break
            if i > 0 and flags['syn']:
                if syn_ack or not flags['ack'] or direction != 'server_to_client':
                    break
                syn_ack = True
            if has_data(packet, exact) and not flags['syn']:
                if not syn_ack:
                    break
                sizes.append(size if direction == 'client_to_server' else -size)
            if len(sizes) == 4:
                if min(sizes) < 0 < max(sizes):
                    result[fid] = tuple(sizes)
                break
    return result


def compare(reference, groups):
    """Exact full patterns and server-only projections, with separate denominators."""
    known = {s for s in reference if s is not None}
    if not known:
        raise ValueError('no complete training prefixes')
    def replies(pattern):
        return tuple(v for v in pattern if v < 0)
    servers = {replies(s) for s in known if len(replies(s)) == 2}
    first_three = {s[:3] for s in known}
    summary = {}
    for name, values in groups.items():
        valid = [s for s in values if s is not None]
        summary[name] = dict(total=len(values), unknown=len(values)-len(valid),
                             unique=len(set(valid)), exact=sum(s in known for s in valid),
                             first_three=sum(s[:3] in first_three for s in valid),
                             server_pairs=len({replies(s) for s in valid if len(replies(s)) == 2}),
                             two_server_sizes=sum(replies(s) in servers for s in valid))
    return {'calibration': [{'signed_ipv4_bytes': k, 'count': n} for k,n in Counter(reference).items() if k],
            'groups': summary}


def cycle(root):
    """Replay verified TUN/HTTPS and matrix archives. Only one DNS project supplies templates."""
    from vps_server.client_ab import replay
    from xray_compare.summarize import read_block
    groups = defaultdict(list)
    projects = set()
    builds = set()
    experiments = set()
    for i in range(1, 4):
        for mode in ('tun', 'tun-ip', 'matrix', 'tun-control', 'tun-padded'):
            matrix = mode == 'matrix'
            path = root/f'block-{i}.json' if matrix else root/mode/f'project-{i}.json'
            report = read_block(path) if matrix else replay(path)
            if report['project'] in projects:
                raise ValueError('project reused')
            projects.add(report['project'])
            data = json.loads(gzip.decompress(path.with_suffix('.packets.json.gz').read_bytes()))
            if matrix:
                for name, cap in data.items():
                    patterns = starts(cap)
                    groups['socks/'+name].extend(patterns[r['wire']['flow_id']]
                                                 for r in report['sessions'] if r['group'] == name)
                continue
            if (bool(report.get('ip_san')) != (mode == 'tun-ip')
                    or bool(report.get('admission_padding')) != (mode == 'tun-padded')):
                raise ValueError('unexpected gateway identity')
            builds.add(json.dumps(report['build'], sort_keys=True))
            if mode in ('tun-control', 'tun-padded'):
                experiments.add((report['image'], json.dumps(report['sources'], sort_keys=True)))
            for name in ('https', 'sessions'):
                patterns = starts(data[name])
                for row in report[name]:
                    if name == 'https':
                        if row['diagnosis'] != 'delivered':
                            continue
                        group = 'https'
                    else:
                        group = 'training' if mode == 'tun' and i == 1 else mode+'/'+row['arm']
                    groups[group].append(patterns[row['wire']['flow_id']])
    if len(builds) != 1 or len(experiments) != 1:
        raise ValueError('mismatched client builds or gateway experiment images')
    return compare(groups.pop('training'), groups)
