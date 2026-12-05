"""Compose integration for the opt-in, metadata-only packet observer."""
import json
from pathlib import Path
from traffic_detection.runtime import annotate

CAPTURE = Path(__file__).resolve().with_name('packet_capture.py')


def service(image, run_id, local_ip, remote_ip, port, protocol):
    return {'image': image, 'pull_policy': 'never', 'profiles': ['packet-capture'],
            'network_mode': 'service:observer', 'entrypoint': ['python', '-u'],
            'command': ['/capture.py', '--local-ip', local_ip, '--remote-ip', remote_ip,
                        '--port', str(port), '--protocol', protocol, '--run-id', run_id],
            'volumes': [str(CAPTURE)+':/capture.py:ro'], 'read_only': True,
            'cap_drop': ['ALL'], 'cap_add': ['NET_RAW'],
            'security_opt': ['no-new-privileges:true'], 'pids_limit': 32, 'mem_limit': '128m'}


def start(comp, cmd, wait_for):
    cmd(comp + ['up', '-d', '--no-deps', '--no-build', '--pull', 'never', 'packet_capture'], timeout=30)
    def ready():
        return '"event": "packet_capture_ready"' in cmd(comp + ['logs', '--no-color', '--no-log-prefix', 'packet_capture'])
    wait_for(ready, seconds=20)


def stop(comp, cmd, run_id):
    cmd(comp + ['stop', '--timeout', '10', 'packet_capture'], timeout=20)
    log = cmd(comp + ['logs', '--no-color', '--no-log-prefix', 'packet_capture'])
    rows = [json.loads(line) for line in log.splitlines() if line.startswith('{')]
    ready = [r for r in rows if r.get('event') == 'packet_capture_ready']
    reports = [r for r in rows if r.get('event') == 'packet_capture_stopped']
    if len(ready) != 1 or len(reports) != 1 or reports[0].get('run_id') != run_id or reports[0].get('schema') != 'rogue-packet-observation-v1':
        raise RuntimeError('packet capture readiness or final report missing or ambiguous')
    return annotate(reports[0])


def udp_crosscheck(capture, observer):
    """Compare one capture point with the UDP proxy's independent counters."""
    counts = {d: 0 for d in ('client_to_server', 'server_to_client')}
    for flow in capture['flows']:
        for direction in counts:
            counts[direction] += flow['totals'][direction]['packets']
    expected = {'client_to_server': observer['directions']['client_to_server']['received'],
                'server_to_client': observer['directions']['server_to_client']['forwarded']}
    return {'capture_packets': counts, 'proxy_packets': expected,
            'status': 'match' if counts == expected else 'mismatch',
            'basis': 'client-to-proxy received; proxy-to-client forwarded'}
