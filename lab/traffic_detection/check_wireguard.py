"""Verify the UDP detector on a fresh Linux kernel WireGuard handshake in local Docker.

Use the local rogue-awg-lab image and a signed Alpine wireguard-tools-wg APK
matching its architecture. No tunnel daemon or network package install is needed.
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import sys
import threading
import uuid

from classify import inspect_capture

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from awg_lab.run import local_docker


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True, timeout=30).strip()


def verify(image, apk):
    local_docker()
    image_id = docker('image', 'inspect', '-f', '{{.Id}}', image)
    capture_file = LAB / 'packet_capture.py'
    name = 'rogue-wg-check-' + uuid.uuid4().hex[:12]
    with ExitStack() as cleanup:
        network = docker('network', 'create', '--internal', name)
        cleanup.callback(docker, 'network', 'rm', network)

        def peer(tunnel_ip):
            container = docker('run', '-d', '--pull', 'never', '--network', network,
                               '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW',
                               '--security-opt', 'no-new-privileges', '--cpus', '0.5',
                               '--memory', '64m', '--pids-limit', '32', '--tmpfs', '/tmp:size=4m',
                               '-v', str(apk) + ':/wg.apk:ro',
                               '-v', str(capture_file) + ':/capture.py:ro',
                               '--entrypoint', 'sleep', image_id, '90')
            cleanup.callback(docker, 'rm', '-f', container)
            docker('exec', container, 'sh', '-ec',
                   'apk add --no-network --no-scripts /wg.apk >/dev/null; '
                   'ip link add wg0 type wireguard; umask 077; wg genkey > /tmp/peer.key; '
                   'wg set wg0 private-key /tmp/peer.key listen-port 37123')
            docker('exec', container, 'ip', 'addr', 'add', tunnel_ip + '/30', 'dev', 'wg0')
            docker('exec', container, 'ip', 'link', 'set', 'wg0', 'up')
            address = docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', container)
            return container, address, docker('exec', container, 'wg', 'show', 'wg0', 'public-key')

        server, server_ip, server_public = peer('10.253.240.1')
        client, client_ip, client_public = peer('10.253.240.2')
        docker('exec', server, 'wg', 'set', 'wg0', 'peer', client_public, 'allowed-ips', '10.253.240.2/32')
        docker('exec', client, 'wg', 'set', 'wg0', 'peer', server_public, 'allowed-ips', '10.253.240.1/32',
               'endpoint', server_ip + ':37123')
        observer = subprocess.Popen(
            ['docker', 'exec', server, 'sh', '-ec',
             'echo $$ > /tmp/capture.pid; exec python3 /capture.py "$@"', 'sh',
             '--local-ip', server_ip, '--remote-ip', client_ip, '--protocol', 'udp',
             '--port', '37123', '--max-seconds', '12', '--run-id', name],
            stdout=subprocess.PIPE, text=True)
        with observer:
            # Windows select() accepts sockets only, not subprocess pipes.
            ready = queue.Queue()
            threading.Thread(target=lambda: ready.put(observer.stdout.readline()), daemon=True).start()
            try:
                line = ready.get(timeout=5)
            except queue.Empty:
                observer.kill()
                raise RuntimeError('capture readiness timed out') from None
            if json.loads(line)['event'] != 'packet_capture_ready':
                raise RuntimeError('capture failed to start')
            docker('exec', client, 'ping', '-c', '1', '-W', '3', '10.253.240.1')
            handshakes = docker('exec', server, 'wg', 'show', 'wg0', 'latest-handshakes').splitlines()
            confirmed = len(handshakes) == 1 and int(handshakes[0].split()[1]) > 0
            docker('exec', server, 'sh', '-ec', 'kill -TERM "$(cat /tmp/capture.pid)"')
            output, _ = observer.communicate(timeout=6)
            if observer.returncode:
                raise RuntimeError('capture failed to finish')
        capture = json.loads(output)
        flows = inspect_capture(capture, [])
        if not (confirmed and capture['quality'] == 'no_known_capture_loss' and len(flows) == 1
                and flows[0]['verdict'] == 'protocol_match'
                and flows[0]['udp_handshakes']['signals'] == {'wireguard': 'linked_exchange'}):
            raise RuntimeError('expected a verified kernel handshake and a matched flow')
        result = {'image_id': image_id, 'data_plane': 'Linux kernel WireGuard',
                  'wg_version': docker('exec', server, 'wg', '--version'),
                  'kernel': docker('exec', server, 'uname', '-r'),
                  'apk_sha256': hashlib.sha256(apk.read_bytes()).hexdigest(),
                  'capture_source_sha256': hashlib.sha256(capture_file.read_bytes()).hexdigest(),
                  'internal_network': True, 'inner_icmp_echo_verified': True,
                  'kernel_handshake_verified': confirmed, 'capture': capture, 'decisions': flows}
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', default='rogue-awg-lab:3.1.20261116')
    parser.add_argument('--wg-apk', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.image, args.wg_apk.resolve(strict=True)), indent=2))
