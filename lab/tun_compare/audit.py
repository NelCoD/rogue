"""Offline cross-check and compact per-direction report for a full TUN series."""
import argparse
from datetime import datetime
import json
import math
from pathlib import Path
import statistics

from report_store import read_report
from run import HZ, NS, PROFILES, validate


def direction(row, side):
    start, end = row['start'][side], row['end'][side]
    if start['options'] != end['options']:
        raise ValueError('queue settings changed during the run')
    opt = start['options']
    if (set(opt) - {'limit', 'seed', 'ecn', 'gap', 'delay', 'loss-random'}
            or opt.get('ecn') or opt.get('gap') or opt.get('delay', {}).get('jitter')
            or any(opt.get(k, {}).get('correlation') for k in ('delay', 'loss-random'))):
        raise ValueError('unexpected impairment or correlation')
    drops = end['drops'] - start['drops']
    # tc reports dequeued packets. Account for data still waiting when
    # counters were sampled, especially after a backlogged TCP download.
    count = end['packets'] - start['packets'] + drops + end['qlen'] - start['qlen']
    if count <= 0 or not 0 <= drops < count:
        raise ValueError('invalid direction counters')
    # Flag gross discrepancies between configured random loss and the qdisc
    # counts (e.g. aggregated UDP datagrams). This is a quality check, not
    # a test of independent trials or a confidence interval for goodput.
    p = PROFILES[row['profile']][1] / 100
    expected = p * count
    if abs(drops - expected) > 6 * math.sqrt(expected * (1 - p)):
        raise ValueError('unexpected realized loss: ' + side)
    return {'packets_including_drops': count, 'dropped': drops, 'pct': 100 * drops / count}


def summarize(report, *, allow_single=False):
    if report['status'] != 'pass' or (report['only'] is not None and not allow_single):
        raise ValueError('requires a complete planned group')
    validate(report)
    rows = []
    last_time = None
    for project in report['projects']:
        row, = project['sessions']
        timestamp = datetime.fromisoformat(row['utc'])
        if timestamp.utcoffset() is None or (last_time and
                (timestamp - last_time).total_seconds() < report['seconds']):
            raise ValueError('missing timezone or overlapping sessions')
        last_time = timestamp
        app = row['app']
        seconds = app['seconds']
        if not 0 < app['max_read_gap_ns'] <= seconds * NS:
            raise ValueError('invalid TCP read gap')
        m = row['metrics']
        if m['max_send_lag_ms'] >= 1000 / HZ:
            raise ValueError('application missed a UDP send interval')
        ints = app['tcp_bytes_by_second']
        rtts = app['udp_rtt_ns']
        valid = sorted(t for t in rtts if t is not None and t <= NS)
        rank = (95 * len(rtts) + 99) // 100
        late = [t for t in rtts if t is not None and t > NS]
        # Unanswered probes are right-censored when the observation ends.
        # Do not assign them a fabricated RTT or count them as wire loss.
        window = min(10, seconds // 2)
        rows.append({
            'transport': project['transport'], 'profile': row['profile'],
            'queue_full': project.get('queue_full'),
            'down': direction(row, 'down'), 'up': direction(row, 'up'),
            'outer_ms': m['outer_rtt_ms'], 'idle_ms': m['idle_udp_ms'],
            'tcp_mbps': m['tcp_mbps'], 'tcp_gap_ms': m['max_tcp_gap_ms'],
            'first_window_mbps': sum(ints[:window]) * 8 / window / 1e6,
            'last_window_mbps': sum(ints[-window:]) * 8 / window / 1e6,
            'window_seconds': window, 'zero_seconds': ints.count(0),
            'median_second_mbps': statistics.median(ints) * 8 / 1e6,
            'udp_p95_with_deadline_ms': valid[rank-1] / 1e6 if len(valid) >= rank else None,
            'udp_p95_on_time_ms': m['loaded_udp_p95_ms'], 'udp_missed_1s': len(rtts) - len(valid),
            'udp_late_replies': len(late), 'udp_unobserved': rtts.count(None),
            'udp_max_observed_ms': max(valid + late) / 1e6 if valid or late else None,
            'udp_on_time_by_window': [sum(t is not None and t <= NS for t in rtts[i:i+window*HZ])
                                      for i in range(0, len(rtts), window * HZ)],
            'udp_sent': len(rtts), 'send_lag_ms': m['max_send_lag_ms'],
            'peer_cpu_ms_mib': m['cpu_ms_mib'],
            'client_cores_approx': m['peer_cpu_us']['entry'] / (seconds * 1e6),
            'server_cores_approx': m['peer_cpu_us']['exit'] / (seconds * 1e6),
        })
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('series', type=Path)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    rows = summarize(read_report(args.series))
    if args.json:
        print(json.dumps(rows, indent=2, allow_nan=False))
        return
    print('TUN   Profile  TCP Mb/s   RTT ms   p95 ms    Missed     Down %     Up %   CPU ms/MiB')
    for r in rows:
        p95 = r['udp_p95_with_deadline_ms']
        tail = '>1000' if p95 is None else f'{p95:.2f}'
        print(f"{r['transport']:5} {r['profile']:7} {r['tcp_mbps']:9.2f} {r['outer_ms']:8.2f} "
              f"{tail:>8} {r['udp_missed_1s']:5}/{r['udp_sent']:<5} {r['down']['pct']:8.3f} "
              f"{r['up']['pct']:8.3f} {r['peer_cpu_ms_mib']:12.2f}")


if __name__ == '__main__':
    main()
