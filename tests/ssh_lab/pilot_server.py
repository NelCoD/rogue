"""One owner on a single Debian pilot host. Stop by 2026-12-17 21:00 UTC."""
import base64
import datetime
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import socket
import ssl
import subprocess as sp
import sys
import time

base=Path('/opt/betty-pilot')
home=base/'home'
auth=home/'.ssh/authorized_keys'
config=base/'credentials'
rule=Path('/etc/ssh/sshd_config.d/01-betty-pilot.conf')
unit=Path('/etc/systemd/system/betty-pilot-expire.service')
timer=unit.with_suffix('.timer')
name='bettypilot'
container='betty-pilot-20261217'
tag='local/betty-ssh-pilot:20261217'
stage='preflight'
cutoff=datetime.datetime(2026,12,17,21,tzinfo=datetime.timezone.utc).timestamp()

def status(msg):
    global stage
    stage=msg
    print('PILOT',msg,flush=True)

def cmd(*args,check=True,timeout=10,input=None):
    return sp.run(args,input=input,capture_output=True,check=check,timeout=timeout)

def check(test,msg):
    if not test:
        raise RuntimeError(msg)

def write(path,data,mode=0o600):
    with path.open('xb') as f:
        f.write(data.encode() if isinstance(data,str) else data)
    path.chmod(mode)

def missing_user():
    try:
        pwd.getpwnam(name)
    except KeyError:
        return True
    return False

def cleanup():
    # The only eligible resources have fixed names checked absent at creation.
    auth.unlink(missing_ok=True)
    label=cmd('docker','inspect','--format','{{index .Config.Labels "betty.end"}}',container,check=False)
    if label.stdout.strip()==b'20261217':
        cmd('docker','rm','-f',container,check=False,timeout=20)
        check(cmd('docker','inspect',container,check=False).returncode,'container busy')
    if rule.exists() and rule.read_bytes().startswith(b'# Betty isolated pilot 20261217\n'):
        rule.unlink()
        cmd('/usr/sbin/sshd','-t')
        cmd('systemctl','reload','ssh')
    for _ in range(20):
        if missing_user():break
        entry=pwd.getpwnam(name)
        check(entry.pw_dir==str(home) and entry.pw_shell=='/usr/sbin/nologin' and entry.pw_uid>0,'unrelated user')
        cmd('/usr/sbin/userdel',name,check=False)
        if not missing_user():time.sleep(.6)
    if not missing_user():
        print('PILOT account locked, retrying removal',flush=True)
        return False
    cmd('docker','image','rm',tag,check=False,timeout=20)
    cmd('systemctl','disable','--now',timer.name,check=False)
    for path in (unit,timer):
        if path.exists() and path.read_bytes().startswith(b'# Betty isolated pilot 20261217\n'):
            path.unlink()
    cmd('systemctl','daemon-reload',check=False)
    if base.is_dir() and not base.is_symlink() and base.stat().st_uid==0:
        shutil.rmtree(base)
    return True

def arm_cleanup():
    write(base/'expire.py',CLEANUP_CODE,0o700)
    write(unit,"""# Betty isolated pilot 20261217
[Unit]
Description=End Betty guest pilot and remove its credentials
After=docker.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/betty-pilot/expire.py
Restart=on-failure
RestartSec=45
""",0o644)
    write(timer,"""# Betty isolated pilot 20261217
[Unit]
Description=End Betty pilot at midnight Moscow time
[Timer]
OnCalendar=2026-12-17 21:00:00 UTC
AccuracySec=1s
Persistent=true
[Install]
WantedBy=timers.target
""",0o644)
    cmd('systemctl','daemon-reload')
    cmd('systemctl','enable','--now',timer.name)
    cmd('systemctl','is-active','--quiet',timer.name)
    status('expiry timer armed 2026-12-17 21:00 UTC')

def build_image(binary):
    status('isolated Docker image')
    build=base/'build'
    build.mkdir()
    write(build/'gateway',binary,0o555)
    write(build/'Dockerfile',"""FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache iproute2 nftables conntrack-tools
COPY gateway /usr/local/bin/rogue-go
ENTRYPOINT ["/usr/local/bin/rogue-go"]
""")
    r=cmd('docker','build','--quiet','-t',tag,str(build),timeout=68,check=False)
    if r.returncode:
        for key in ('toomanyrequests','unauthorized','manifest unknown','TLS handshake timeout','no such host','temporary error','not found','rate limit','failed to fetch','network is unreachable'):
            if key.lower().encode() in (r.stdout+r.stderr).lower(): print('PILOT Docker',key,flush=True)
        raise RuntimeError('image build failed')
    shutil.rmtree(build)

def provision(pub,peer,binary):
    status('host safeguards')
    source,_,dest,port=os.environ['SSH_CONNECTION'].split()
    ip=ipaddress.IPv4Address(sys.argv[1])
    check(str(ip)==dest and ip.is_global and port=='22' and os.geteuid()==0,'host mismatch')
    check(90<cutoff-time.time()<86400,'invalid time')
    check(Path('/dev/net/tun').is_char_device() and os.uname().machine=='x86_64','TUN or CPU')
    check(missing_user() and not any(os.path.lexists(p) for p in (base,rule,unit,timer)),'name conflict')
    cmd('systemctl','is-active','--quiet','ssh')
    cmd('/usr/sbin/sshd','-t')
    cmd('docker','info','--format','{{.ServerVersion}}')
    check(cmd('docker','inspect',container,check=False).returncode and cmd('docker','image','inspect',tag,check=False).returncode,'docker conflict')
    check(not cmd('ss','-Hntl','sport = :4433').stdout,'port in use')
    addresses=json.loads(cmd('ip','-j','-4','addr','show').stdout)
    deny={str(ip)+'/32'}
    for dev in addresses:
        for a in dev['addr_info']:
            if ipaddress.IPv4Address(a['local']).is_global:deny.add(a['local']+'/32')
    for route in json.loads(cmd('ip','-j','-4','route','show','default').stdout):
        if route.get('gateway'):deny.add(str(ipaddress.IPv4Address(route['gateway']))+'/32')
    base.mkdir()
    base.chmod(0o755)
    try:
        arm_cleanup()
        build_image(binary)
        status('gateway credentials')
        config.mkdir()
        write(config/'ca.crt',ssl.DER_cert_to_PEM_cert(peer))
        write(config/'peer.sha256',hashlib.sha256(peer).hexdigest())
        key,cert=config/'server.key',config/'server.crt'
        cmd('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes',
            '-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=betty-pilot.test',
            '-addext','subjectAltName=DNS:betty-pilot.test','-addext','extendedKeyUsage=serverAuth')
        der=ssl.PEM_cert_to_DER_cert(cert.read_text())
        status('gateway startup')
        cmd('docker','run','--rm','-d','--name',container,'--label','betty.end=20261217',
            '--cap-drop','ALL','--cap-add','NET_ADMIN','--device','/dev/net/tun:/dev/net/tun:rw',
            '--sysctl','net.ipv4.ip_forward=1','--security-opt','no-new-privileges:true',
            '--pids-limit','64','--read-only','--tmpfs','/var/log/rogue:rw,noexec,nosuid,size=12m,mode=0700',
            '-v',str(config)+':/etc/rogue:ro','-p','127.0.0.1:4433:4433/tcp',
            '-e','BETTY_PILOT_TCP_50=1','-e','ROGUE_BLOCKED_NETWORKS='+','.join(sorted(deny)),tag,timeout=18)
        for _ in range(25):
            time.sleep(.2)
            result=cmd('docker','exec',container,'ss','-4Hlnt','sport = :4433',check=False)
            if result.returncode==0 and result.stdout:break
        else: raise RuntimeError('gateway is not listening')
        check(cmd('docker','port',container,'4433/tcp').stdout.strip()==b'127.0.0.1:4433','binding')
        status('loopback gateway ready')
        (home/'.ssh').mkdir(parents=True)
        home.chmod(0o755)
        (home/'.ssh').chmod(0o755)
        cmd('/usr/sbin/useradd','--system','--no-create-home','--no-log-init','--no-user-group','--gid','nogroup',
            '--shell','/usr/sbin/nologin','--expiredate','2026-12-18','--home-dir',str(home),name)
        status('restricted OpenSSH account')
        admin_args=('/usr/sbin/sshd','-T','-C','user=root,addr='+source+',host=lab')
        before=cmd(*admin_args).stdout
        write(rule,"""# Betty isolated pilot 20261217
Match User bettypilot
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding local
    AllowStreamLocalForwarding no
    PermitOpen 127.0.0.1:4433
    PermitListen none
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    MaxSessions 0
    ForceCommand /usr/sbin/nologin
Match all
""",0o644)
        cmd('/usr/sbin/sshd','-t')
        check(cmd(*admin_args).stdout==before,'administrator settings differ')
        cfg=cmd('/usr/sbin/sshd','-T','-C','user='+name+',addr='+source+',host=lab').stdout.decode().splitlines()
        for setting in ('authenticationmethods publickey','maxsessions 0','allowtcpforwarding local',
                        'allowstreamlocalforwarding no','permitopen 127.0.0.1:4433','permitlisten none'):
            check(setting in cfg,'unverified ssh policy')
        cmd('systemctl','reload','ssh')
        write(auth,'restrict,port-forwarding,command="/usr/sbin/nologin",permitopen="127.0.0.1:4433",'
                   'permitlisten="127.0.0.1:22",expiry-time="20261217210000Z" ssh-ed25519 '+pub+'\n',0o644)
        print('READY',base64.b64encode(der).decode(),flush=True)
        check(sys.stdin.buffer.readline(64)==b'ENROLLED\n','no guest confirmation')
        status('committed, SSH only, loopback gateway, expires 21:00 UTC')
    except BaseException:
        signal.alarm(0)
        signal.signal(signal.SIGHUP,signal.SIG_IGN)
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        if cleanup():print('PILOT rolled back',flush=True)
        raise

def expire(*_):
    raise TimeoutError()

def main():
    os.umask(0o077)
    for sig in (signal.SIGALRM,signal.SIGHUP,signal.SIGTERM):
        signal.signal(sig,expire)
    signal.alarm(141)
    n,sha,pub,peer=sys.stdin.buffer.readline(4096).decode('ascii').split()
    check(re.fullmatch(r'AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}',pub) and 0<int(n)<12000000,'input')
    data=sys.stdin.buffer.read(int(n))
    check(hashlib.sha256(data).hexdigest()==sha,'transfer')
    image=gzip.decompress(data)
    check(image.startswith(b'\x7fELF') and len(image)<25000000,'image')
    peer=base64.b64decode(peer,validate=True)
    check(100<len(peer)<2048,'identity')
    provision(pub,peer,image)

if __name__=='__main__':
    try:main()
    except Exception as exc:
        if isinstance(exc,sp.CalledProcessError):
            print('PILOT command',Path(exc.cmd[0]).name,'status',exc.returncode,flush=True)
            for why in ('not allowed within a Match block','unknown option','permission denied','Cannot connect to the Docker daemon','already in use','not found','not supported','Operation not permitted','Bad configuration option','not loaded'):
                if why.lower().encode() in (exc.stderr or b'').lower():
                    print('PILOT detail',why,flush=True)
        print('PILOT failed',stage,type(exc).__name__,exc if isinstance(exc,RuntimeError) else '',flush=True)
        sys.exit(1)
