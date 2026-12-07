"""Size local workloads from one exported client.jsonl. No packet or session replay."""
import argparse
from collections import deque
import json
from pathlib import Path

FIELDS=('interval_ms','connected_ms','downtime_ms','sent_bytes','received_bytes','tcp_streams',
        'tcp_peak','open_errors','aborted_streams','udp_dropped_batches','main_dropped_batches',
        'wintun_dropped_packets','reconnects')


def profile(lines):
    """Use at most the last eight non-overlapping windows since the last start."""
    windows=deque(maxlen=8)
    started=ended=False
    lost=udp=0
    for line in lines:
        try:
            row=json.loads(line)
        except (ValueError,UnicodeError):
            raise ValueError('incomplete or malformed client log') from None
        if not isinstance(row,dict) or row.get('v')!=1 or row.get('component')!='client':
            raise ValueError('expected Rogue client journal v1')
        event=row.get('event')
        if event=='connect_requested':
            windows.clear()
            lost=udp=0
            started,ended=True,False
        if event=='disconnected':
            ended=True
        if event=='udp_connected':
            udp+=1
        if type(row.get('lost',0)) is not int or row.get('lost',0)<0:
            raise ValueError('invalid journal loss counter')
        lost+=row.get('lost',0)
        if event not in ('client_stats','connection_lost','disconnected') or 'client_stats' not in row:
            continue
        block=row['client_stats']
        if not isinstance(block,dict) or any(type(block.get(k)) is not int or block[k]<0 for k in FIELDS):
            raise ValueError('incomplete client counters')
        windows.append({k:block[k] for k in FIELDS})
    if not windows:
        raise ValueError('no complete client windows')
    return dict(schema='rogue-local-usage-v1',windows=len(windows),start_seen=started,end_seen=ended,
                lost_events=lost,udp_connections_since_start=udp,
                counters={k:(max if k=='tcp_peak' else sum)(w[k] for w in windows) for k in FIELDS})


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('journal',type=Path,help='local export of client.jsonl')
    args=parser.parse_args()
    with args.journal.open('rb') as src:
        print(json.dumps(profile(src),indent=2))
