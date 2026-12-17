"""One foreground administrative session. No changes to sshd or firewall."""
import base64
import datetime
import gzip
import grp
import hashlib
import ipaddress
import json
import os
import pathlib
import pwd
import re
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import time

def timed_out(*_):
    raise TimeoutError()

def counters(line):
    def field(name, default=0):
        match = re.search(r'(?:^|\s)'+name+r':([0-9.]+)',line)
        return float(match[1]) if match else default
    r = re.search(r'\bretrans:\d+/(\d+)',line)
    return [int(field('bytes_sent',-1)),int(field('bytes_retrans')),int(r[1]) if r else 0,
            field('rtt',-1),int(field('cwnd',-1)),int(field('ssthresh',-1)),int(field('unacked')),
            field('busy'),field('rwnd_limited'),field('sndbuf_limited'),int(field('mss',-1)),
            int(field('bytes_acked',-1)),field('rto',-1),int(field('notsent'))]

def snapshot(source,admin,uid):
    # Collect only sender counters for active connections from this lab to
    # OpenSSH, excluding the administrative session. Check the owning sshd UID
    # before retaining statistics. No ports, PIDs, addresses or payloads leave.
    filt=f'( sport = :22 and dst {source} and dport != :{admin} )'
    try:
        proc=subprocess.run(['/usr/bin/ss','-HntipO','state','established',filt],
                            capture_output=True,text=True,timeout=.6)
        if proc.returncode:
            return 'unsupported'
        rows={}
        for line in proc.stdout.splitlines():
            for pid in re.findall(r'"sshd(?:-session)?",pid=(\d+)',line):
                try:
                    status=pathlib.Path('/proc',pid,'status').read_text()
                    owner=re.search(r'^Uid:\s+(\d+)\s+(\d+)',status,re.M)
                    if owner and int(owner[1])==int(owner[2])==uid:
                        rows[pid]=counters(line)
                except OSError:
                    continue
        return rows
    except (OSError,ValueError,subprocess.TimeoutExpired):
        return 'unavailable'

def watch(stream,source,admin,uid):
    # One sample before GO, then sample locally without sending through SSH
    # until both the payload and echo window have finished.
    begin=time.monotonic()
    series={}
    status='no_match'
    for i in range(60):
        stamp=round(1000*(time.monotonic()-begin))
        rows=snapshot(source,admin,uid)
        if isinstance(rows,dict):
            for pid,fields in rows.items():
                series.setdefault(pid,[]).append([stamp]+fields)
        else:
            status=rows
        if not i:
            print('WATCHING',flush=True)
        if select.select([stream],[],[],.25)[0]:
            if stream.readline(32).strip()!=b'READ':
                raise RuntimeError('invalid end of sampling')
            by_size=sorted(series.values(),key=lambda x:x[-1][1]-x[0][1],reverse=True)
            print('STATS',json.dumps(by_size or status,separators=(',',':')),flush=True)
            return
    raise TimeoutError()

def remove_account(name, previous=False):
    if not re.fullmatch(r'btrial[0-9a-f]{12}',name):
        raise ValueError('unexpected name')
    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        return
    if (entry.pw_shell != '/usr/sbin/nologin' or not 0 < entry.pw_uid < 1000 or
            [u.pw_name for u in pwd.getpwall() if u.pw_uid == entry.pw_uid] != [name] or
            entry.pw_gid != grp.getgrnam('nogroup').gr_gid or
            not re.fullmatch(r'/tmp/betty-trial-[a-zA-Z0-9_-]+/home',entry.pw_dir)):
        raise ValueError('unexpected account')
    if previous and os.path.lexists(os.path.dirname(entry.pw_dir)):
        raise ValueError('previous working directory still present')
    # A disconnected client may leave a forwarding-only sshd child behind.
    # Use pidfds to avoid signalling a reused PID. Never touch the daemon,
    # a privileged monitor or a different user's session.
    for attempt in range(24):
        if pwd.getpwnam(name) != entry:
            raise RuntimeError('account changed')
        result = subprocess.run(['/usr/sbin/userdel',name],capture_output=True,timeout=4)
        try:
            pwd.getpwnam(name)
        except KeyError:
            return
        if attempt in (2,9):
            print('CLEANUP pending status',result.returncode,flush=True)
            for path in pathlib.Path('/proc').glob('[0-9]*'):
                try:
                    uids = re.search(rb'^Uid:\s+(.*)$',(path/'status').read_bytes(),re.M)
                    if not uids or list(map(int,uids[1].split())) != [entry.pw_uid]*4:
                        continue
                    fd = os.pidfd_open(int(path.name))
                    try:
                        again = re.search(rb'^Uid:\s+(.*)$',(path/'status').read_bytes(),re.M)
                        if (again and again[1]==uids[1] and
                                (path/'comm').read_text().strip() in ('sshd','sshd-session','sshd-auth') and
                                name.encode() in (path/'cmdline').read_bytes()):
                            signal.pidfd_send_signal(fd,signal.SIGTERM if attempt==2 else signal.SIGKILL)
                    finally:
                        os.close(fd)
                except (OSError,AttributeError):
                    continue
        time.sleep(.5)
    print('CLEANUP account-retained',name,flush=True)
    raise RuntimeError('cleanup')

def main():
    os.umask(0o077)
    signal.signal(signal.SIGHUP, timed_out)
    signal.signal(signal.SIGTERM, timed_out)
    signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(116)
    source, admin, local, port = os.environ['SSH_CONNECTION'].split()
    plan=sys.argv[2]
    if plan not in ('classic','paired','paced') or not admin.isdecimal():
        raise ValueError('bad plan')
    if os.getuid() != 0 or port != '22' or ipaddress.ip_address(source).version != 4 or os.uname().machine != 'x86_64':
        raise ValueError('host')
    stream = sys.stdin.buffer
    n, expected, pub, peer = stream.readline(4096).decode('ascii').split()
    if not (re.fullmatch(r'AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}', pub)
            and 100 < len(base64.b64decode(peer, validate=True)) < 2048 and 0 < int(n) < 12000000):
        raise ValueError('invalid input')
    data = stream.read(int(n))
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('transfer')
    image = gzip.decompress(data)
    if not image.startswith(b'\x7fELF') or len(image) > 25000000:
        raise ValueError('image')
    print("SETUP image-verified",flush=True)
    if sys.argv[1] != '-':
        remove_account(sys.argv[1],previous=True)
        print('CLEANUP previous-account-absent',flush=True)
    name = 'btrial' + secrets.token_hex(6)
    with tempfile.TemporaryDirectory(prefix='betty-trial-') as td:
        root = pathlib.Path(td)
        binary = root / 'gateway'
        binary.write_bytes(image)
        binary.chmod(0o755)
        home = root / 'home'
        keys = home / '.ssh'
        keys.mkdir(parents=True)
        for folder in [root,home,keys]:
            folder.chmod(0o755)
        until = datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=3)
        file = keys / 'authorized_keys'
        # Debian OpenSSH: deny command execution, PTY, agent and X11. The
        # only permitted reverse bind is a privileged port occupied by sshd.
        file.write_text('restrict,port-forwarding,command="/usr/sbin/nologin",'
                        'permitopen="127.0.0.1:4433",permitlisten="127.0.0.1:22",'
                        'expiry-time="'+until.strftime('%Y%m%d%H%M%SZ')+'",from="'+source+
                        '" ssh-ed25519 '+pub+'\n',encoding='ascii')
        file.chmod(0o644)
        if not os.access('/usr/sbin/nologin',os.X_OK):
            raise ValueError('no nologin')
        proc = None
        added = False
        try:
            subprocess.run(['/usr/sbin/useradd','--system','--no-create-home','--no-log-init',
                            '--home-dir',str(home),'--no-user-group','--gid','nogroup',
                            '--shell','/usr/sbin/nologin','--expiredate',str(until.date()+datetime.timedelta(days=1)),
                            name],check=True)
            added = True
            entry=pwd.getpwnam(name)
            if not entry.pw_uid or entry.pw_dir != str(home):
                raise ValueError('account')
            print("SETUP temporary-account",flush=True)
            proc=subprocess.Popen([str(binary),'-test.run=^TestTemporaryGateway$','-test.timeout=115s','-test.v'],
                 stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                 user=entry.pw_uid, group=entry.pw_gid,extra_groups=[],cwd=td,
                 env={'BETTY_SOURCE':source,'BETTY_PEER':peer,'BETTY_LAB':'one-trial','BETTY_PLAN':plan,'GOMAXPROCS':'2'})
            for line in proc.stdout:
                if line.startswith(b'READY '):
                    print(line.decode('ascii').strip(),name,flush=True)
                    break
            else:
                raise RuntimeError('gateway')
            replies = {b'NEXT':(b'IDLE',b'RESET'),b'REVOKE':(b'REVOKED',),b'VERIFY':(b'REJECTED',b'UNKNOWN')}
            while True:
                request = stream.readline(32).strip()
                if not request:
                    break
                if request==b'WATCH' and plan in ('paired','paced'):
                    watch(stream,source,admin,entry.pw_uid)
                    continue
                if request not in replies:
                    raise ValueError('unexpected control')
                if request==b'REVOKE':
                    file.unlink()
                proc.stdin.write(request+b'\n')
                proc.stdin.flush()
                for line in proc.stdout:
                    if line.strip() in replies[request]:
                        print(line.decode('ascii').strip(),flush=True)
                        break
                else:
                    raise RuntimeError('gateway control')
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGHUP,signal.SIG_IGN)
            signal.signal(signal.SIGTERM,signal.SIG_IGN)
            file.unlink(missing_ok=True)
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(3)
            if added:
                remove_account(name)
    if not root.exists():
        print('CLEANUP account-absent files-absent gateway-stopped',flush=True)

try:
    main()
except Exception as exc:
    print('ERROR',type(exc).__name__,exc if isinstance(exc,(ValueError,RuntimeError)) else '',flush=True)
    sys.exit(1)
