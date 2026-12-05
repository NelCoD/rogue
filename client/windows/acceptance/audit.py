#!/usr/bin/env python3
"""Count outbound IP metadata in a bounded interval of one continuous uplink trace."""
import argparse
from collections import Counter
import csv
import json
import sys


def audit(rows, start, end, endpoint, port):
    counts = Counter()
    for row in rows:
        if len(row) != 6:
            raise ValueError('expected six tab-separated tshark fields')
        ts, v4, v6, tcp, udp_src, udp_dst = row
        if not start <= float(ts) < end:
            continue
        if v6:
            counts['direct_ipv6'] += 1
        elif v4 == endpoint and tcp == str(port):
            counts['gateway_tcp'] += 1
        elif v4 == '255.255.255.255' and (udp_src, udp_dst) == ('68', '67'):
            counts['dhcp_broadcast'] += 1
        elif v4:
            counts['other_direct_ipv4'] += 1
        if (tcp == '53' or udp_dst == '53') and not (v4 == endpoint and tcp == str(port)):
            counts['direct_dns_port_53'] += 1
        if udp_dst == '16101' and v4:
            counts['ipv4_canary'] += 1
        if udp_dst == '16102' and v6:
            counts['ipv6_canary'] += 1
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', help='headerless TSV from the external vSwitch')
    parser.add_argument('phase', choices=('control','connected','interrupted'))
    parser.add_argument('start', type=float, help='observer epoch seconds, inclusive')
    parser.add_argument('end', type=float, help='observer epoch seconds, exclusive')
    parser.add_argument('endpoint')
    parser.add_argument('--port', type=int, default=4433)
    args = parser.parse_args()
    if args.end <= args.start:
        parser.error('empty interval')
    with open(args.trace, newline='') as stream:
        counts = audit(csv.reader(stream, delimiter='\t'), args.start, args.end, args.endpoint, args.port)
    print(json.dumps(dict(counts), sort_keys=True))
    if args.phase == 'control':
        return int(not all(counts[k] for k in ('ipv4_canary','ipv6_canary','direct_dns_port_53')))
    if args.phase == 'connected' and not counts['gateway_tcp']:
        return 1
    # A quiet interrupted interval is meaningful only between working controls.
    return int(bool(counts['other_direct_ipv4'] or counts['direct_ipv6'] or counts['direct_dns_port_53']))

if __name__ == '__main__':
    sys.exit(main())
