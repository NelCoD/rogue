"""NeonLink-Lab only. Never copy a password to the VM's clipboard or files."""
import os
import ipaddress
import sys
import subprocess
from pathlib import Path
import base64
import gzip
import hashlib
import threading

ip,key,mode,_=sys.argv[1:]
if os.environ['COMPUTERNAME']!='NEON-LAB' or str(ipaddress.IPv4Address(ip))!=ip:
    raise SystemExit('Wrong lab')
disc=Path(__file__).parent
Path("known").write_text(ip+' ssh-ed25519 '+key+'\n',encoding='ascii')
os.environ['NEON_EXPECTED_PROMPT']=f"root@{ip}'s password:"
ssh=[str(Path(os.environ['SystemRoot'])/'System32/OpenSSH/ssh.exe'),
     '-4','-T','-F','NUL','-o','ConnectTimeout=8','-o','StrictHostKeyChecking=yes',
     '-o','HostKeyAlgorithms=ssh-ed25519','-o','GlobalKnownHostsFile=NUL','-o','UserKnownHostsFile=known',
     '-o','PreferredAuthentications=password','-o','NumberOfPasswordPrompts=1','-o','ForwardAgent=no',
     '-o','ServerAliveInterval=8','-o','ServerAliveCountMax=2','root@'+ip]
inspect=r"""
import os,shutil,subprocess,pwd,time,sys
print('PILOT UTC',time.strftime('%Y-%m-%d %H:%M',time.gmtime()))
print('PILOT platform',os.uname().machine,open('/etc/os-release').read().split('PRETTY_NAME=')[1].splitlines()[0])
print('PILOT tools',*[t for t in ['ip','ss','nft','conntrack','docker','podman','openssl','systemd-run','systemctl','unshare','sshd','nsenter','iptables'] if shutil.which(t)])
print('PILOT tun',os.path.exists('/dev/net/tun'),'systemd',os.path.isdir('/run/systemd/system'),'forward',open('/proc/sys/net/ipv4/ip_forward').read().strip())
print('PILOT binding',os.environ['SSH_CONNECTION'].split()[2]==sys.argv[1],'4433 free',not subprocess.check_output(['ss','-Hntl','sport = :4433']))
print('PILOT sshd include',any(x.strip().startswith('Include /etc/ssh/sshd_config.d/') for x in open('/etc/ssh/sshd_config')))
print('PILOT path conflict',any(os.path.lexists(p) for p in ['/opt/betty-pilot','/etc/ssh/sshd_config.d/01-betty-pilot.conf','/etc/systemd/system/betty-pilot.service']))
print('PILOT user conflict',any(p.pw_name=='bettypilot' for p in pwd.getpwall()))
for name in ['docker','ssh','sshd']:
    print('PILOT',name,subprocess.run(['systemctl','is-active',name],capture_output=True).stdout.decode().strip())
if shutil.which('docker'):
    for img in ['alpine:3.22','alpine:3.23','alpine:latest','alpine:3.24']:
        if not subprocess.run(['docker','image','inspect',img],capture_output=True).returncode: print('PILOT image',img)
"""
def command(payload):
    data=base64.b64encode(gzip.compress(payload)).decode('ascii')
    return "python3 -u -c 'import base64,gzip;exec(gzip.decompress(base64.b64decode(\""+data+"\")))' "+ip

if mode=='Inspect':
    r=subprocess.run(ssh+[command(inspect.encode())],stdin=subprocess.DEVNULL,capture_output=True,timeout=76)
    for line in r.stdout.decode().splitlines():
        if line.startswith('PILOT '):print(line,flush=True)
    if r.returncode:
        print('Inspection failed',r.returncode,flush=True)
        sys.exit(1)
elif mode=='Provision':
    source=(disc/'pilot_server.py').read_text('utf-8')
    cleanup=source.split('def arm_cleanup():')[0]+'\nif not cleanup():sys.exit(1)\n'
    remote=('CLEANUP_CODE='+repr(cleanup)+'\n'+source).encode('utf-8')
    image=(disc/'pilot-gateway.gz').read_bytes()
    client=subprocess.Popen([str(disc/'pilot-enroll.exe'),ip,key],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    admin=None
    def cancel():
        if admin and admin.poll() is None:admin.terminate()
        if client.poll() is None:client.terminate()
    guard=threading.Timer(157,cancel)
    guard.start()
    try:
        line=client.stdout.readline()
        if not line.startswith(b'PUBLIC '):
            print('FAIL guest preflight',line.decode('ascii').strip() if line.startswith(b'FAIL ') else '',flush=True)
            sys.exit(1)
        _,pub,peer=line.split()
        admin=subprocess.Popen(ssh+[command(remote)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        admin.stdin.write(b' '.join([str(len(image)).encode(),hashlib.sha256(image).hexdigest().encode(),pub,peer])+b'\n'+image)
        admin.stdin.flush()
        committed=False
        for line in admin.stdout:
            if line.startswith(b'PILOT '):
                print(line.decode('ascii').strip(),flush=True)
                committed |= line.startswith(b'PILOT committed')
            elif line.startswith(b'READY '):
                client.stdin.write(line)
                client.stdin.close()
                ok=False
                for reply in client.stdout:
                    if reply.strip()==b'ENROLLED':ok=True
                    if reply.startswith((b'PASS ',b'FAIL ')):print(reply.decode('ascii').strip(),flush=True)
                admin.stdin.write(b'ENROLLED\n' if ok and client.wait()==0 else b'ABORT\n')
                admin.stdin.close()
        if admin.wait()!=0 or not committed:sys.exit(1)
        print('PASS  Profile enrolled in the guest service.',flush=True)
    finally:
        guard.cancel()
        cancel()
else:
    raise SystemExit('Not provisioned')
