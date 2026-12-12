"""Check repeatability of cold TCP starts independently of the behavioral score."""
from collections import defaultdict


def usable(capture):
    if capture.get('schema') == 'observer-host-v1':
        return capture.get('quality') == 'unverified'
    return (capture.get('quality') == 'no_known_capture_loss' and capture.get('drain_complete') is True
            and capture.get('kernel', {}).get('drops') == 0)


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
        if (not usable(capture) or capture.get('phase_check', 'valid') != 'valid'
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
