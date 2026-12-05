#!/usr/bin/env python3
"""Count outbound IP metadata in a bounded interval of one continuous uplink trace."""
import argparse
from collections import Counter
import csv
import ipaddress
import json
import sys


def audit(rows, start, end, endpoint, port, targets=None):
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
        if targets and udp_dst == '16101' and v4 == targets[0]:
            counts['ipv4_canary'] += 1
        if targets and udp_dst == '16102' and v6 and ipaddress.IPv6Address(v6) == targets[1]:
            counts['ipv6_canary'] += 1
        if targets and udp_dst == '53' and v4 == targets[2]:
            counts['dns_canary'] += 1
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', help='headerless TSV from the external vSwitch')
    parser.add_argument('phase', choices=('control','connected','interrupted'))
    parser.add_argument('start', type=float, help='observer epoch seconds, inclusive')
    parser.add_argument('end', type=float, help='observer epoch seconds, exclusive')
    parser.add_argument('endpoint')
    parser.add_argument('--port', type=int, default=4433)
    parser.add_argument('--canaries', nargs=3, metavar=('IPV4', 'IPV6', 'DNS'),
                        help='destinations passed to canaries.ps1; required for a positive control')
    args = parser.parse_args()
    if args.end <= args.start:
        parser.error('empty interval')
    if args.phase == 'control' and not args.canaries:
        parser.error('control requires --canaries IPV4 IPV6 DNS')
    targets = None
    if args.canaries:
        v4, v6, dns = args.canaries
        try:
            targets = (str(ipaddress.IPv4Address(v4)), ipaddress.IPv6Address(v6), str(ipaddress.IPv4Address(dns)))
        except ValueError as exc:
            parser.error(str(exc))
    with open(args.trace, newline='') as stream:
        counts = audit(csv.reader(stream, delimiter='\t'), args.start, args.end, args.endpoint, args.port, targets)
    print(json.dumps(dict(counts), sort_keys=True))
    if args.phase == 'control':
        return int(not all(counts[k] for k in ('ipv4_canary','ipv6_canary','dns_canary')))
    if args.phase == 'connected' and not counts['gateway_tcp']:
        return 1
    # A quiet interrupted interval is meaningful only between working controls.
    return int(bool(counts['other_direct_ipv4'] or counts['direct_ipv6'] or counts['direct_dns_port_53']))

if __name__ == '__main__':
    sys.exit(main())
