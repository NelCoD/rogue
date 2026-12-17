"""Run in the unprivileged guest, with a verified read-only data disc."""
import base64
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time

disc = Path(__file__).parent
ip, key, mode, previous = sys.argv[1:]
if not re.fullmatch(r'-|btrial[a-f0-9]{12}',previous):
    raise SystemExit('Not a previous trial account')
if os.environ['COMPUTERNAME'] != 'NEON-LAB' or str(ipaddress.IPv4Address(ip)) != ip:
    raise SystemExit('Not a lab guest or invalid address')
if mode not in ('check','measure','check-ssh','measure-ssh','check-paced','measure-paced'):
    raise SystemExit('Invalid mode')
variant={'ssh':'paired','paced':'paced'}.get(mode.partition('-')[2],'classic')
os.environ['BETTY_PLAN']=variant
os.environ.update(BETTY_SERVER=ip, BETTY_HOST=key, GOMAXPROCS='2')
Path("known").write_text(ip+' ssh-ed25519 '+key+'\n',encoding='ascii')
client = subprocess.Popen([str(disc / 'trial.exe'),'-test.run=^TestTransportTrial$',
                           '-test.timeout=144s','-test.v'], stdin=subprocess.PIPE,stdout=subprocess.PIPE)
admin = None
def terminate():
    if admin is not None and admin.poll() is None:
        admin.terminate()
    if client.poll() is None:
        client.terminate()

watchdog = threading.Timer(138,terminate)
watchdog.start()

def get_peer():
    for line in client.stdout:
        if line.startswith(b'PEER '):
            _,pk,cert=line.split()
            if len(base64.b64decode(pk,validate=True))==51 and 100<len(base64.b64decode(cert,validate=True))<2048:
                return pk,cert
    raise RuntimeError('Test identity missing')

def run():
    global admin
    pk,cert=get_peer()
    remote=base64.b64encode(gzip.compress((disc/'remote.py').read_bytes())).decode('ascii')
    image=(disc/'gateway.gz').read_bytes()
    if mode.startswith('check'):
        # No SSH connection and no read of host clipboard.
        client.stdin.close()
        client.wait(5)
        os.environ['NEON_EXPECTED_PROMPT']='Enter passphrase:'
        subprocess.run(['ssh-keygen.exe','-q','-t','ed25519','-N','probe-only-123','-f','fake'],check=True)
        subprocess.run(['ssh-keygen.exe','-y','-f','fake'],check=True,stdout=subprocess.DEVNULL)
        print('PASS  Offline guest client, throwaway identity and askpass.',flush=True)
        return
    os.environ['NEON_EXPECTED_PROMPT']=f"root@{ip}'s password:"
    cmd=[str(Path(os.environ['SystemRoot'])/'System32/OpenSSH/ssh.exe'),
         '-4','-T','-F','NUL','-o','ConnectTimeout=6','-o','StrictHostKeyChecking=yes',
         '-o','HostKeyAlgorithms=ssh-ed25519','-o','GlobalKnownHostsFile=NUL','-o','UserKnownHostsFile=known',
         '-o','PreferredAuthentications=password','-o','NumberOfPasswordPrompts=1','-o','ForwardAgent=no',
         '-o','ServerAliveInterval=8','-o','ServerAliveCountMax=2',
         'root@'+ip,"python3 -u -c 'import base64,gzip;exec(gzip.decompress(base64.b64decode(\""+remote+"\")))' "+previous+' '+variant]
    admin=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    header=b' '.join([str(len(image)).encode(),hashlib.sha256(image).hexdigest().encode(),pk,cert])
    admin.stdin.write(header+b'\n')
    admin.stdin.write(image)
    admin.stdin.flush()
    for line in admin.stdout:
        if line.startswith(b'READY '):
            print("SETUP gateway-ready",flush=True)
            client.stdin.write(line)
            client.stdin.flush()
            break
        if line.startswith((b'SETUP ',b'ERROR ',b'CLEANUP ')):
            print(line.decode('ascii').strip(),flush=True)
    else:
        raise RuntimeError('Gateway not ready')
    completed=False
    for line in client.stdout:
        if line.startswith(b'REPORT '):
            _,label,payload=line.split(b' ',2)
            result=json.loads(payload)
            print('REPORT',label.decode('ascii'),json.dumps(result,separators=(',',':')),flush=True)
            if label==b'duration_ms':
                completed=True
        if line.strip() in (b'WATCH',b'READ') and variant in ('paired','paced'):
            admin.stdin.write(line.strip()+b'\n')
            admin.stdin.flush()
            reply=admin.stdout.readline().strip()
            if line.strip()==b'READ' and reply.startswith(b'STATS '):
                samples=json.loads(reply[6:])
                print('REPORT counters',json.dumps(samples,separators=(',',':')),flush=True)
            elif reply!=b'WATCHING':
                raise RuntimeError('Missing TCP counters')
            client.stdin.write(b'OK\n')
            client.stdin.flush()
        if line.strip() in (b'REVOKE', b'NEXT', b'VERIFY'):
            admin.stdin.write(line.strip()+b'\n')
            admin.stdin.flush()
            reply=admin.stdout.readline().strip()
            if reply not in (b'REVOKED',b'IDLE',b'RESET',b'REJECTED',b'UNKNOWN'):
                raise RuntimeError('Missing gateway acknowledgement')
            client.stdin.write(reply+b'\n')
            client.stdin.flush()
    if client.wait()!=0 or not completed:
        raise RuntimeError('Incomplete series')

try:
    try:
        run()
    finally:
        if admin is not None:
            try:
                admin.stdin.close()
            except OSError:
                pass
            cleaned=False
            for line in admin.stdout:
                if line.startswith((b'CLEANUP ',b'ERROR ')):
                    print(line.decode('ascii').strip(),flush=True)
                    if line.strip()==b'CLEANUP account-absent files-absent gateway-stopped':
                        cleaned=True
            status=admin.wait()
            stderr=admin.stderr.read()
            if status or not cleaned:
                cause=next((x for x in ('Permission denied','Host key verification failed','Connection timed out','Connection refused','python3: command not found') if x.encode() in stderr),'remote setup or cleanup')
                print("ERROR",cause,flush=True)
                raise RuntimeError(cause)
finally:
    watchdog.cancel()
    terminate()
    client.wait(5)
