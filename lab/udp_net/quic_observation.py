"""Optional bounded QUIC observer in a separate process.

The producer never waits for queue space or parsing; only the end-of-session
collection has a bounded wait. CPU and IPC overhead still exist.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

MAX_DATAGRAM=65535
SOCKET_BUFFER=65536
SHUTDOWN_SECONDS=1.0


class Observer:
    def __init__(self, blocked_names=(), executable=None):
        self.submitted=0; self.queued=0; self.skipped=0; self.error=None
        self.sock=None; self.process=None
        try:
            parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
            try:
                parent.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,SOCKET_BUFFER)
                parent.setblocking(False)
                env={**os.environ,'QUIC_OBSERVER_NAMES':json.dumps(list(blocked_names))}
                path=str(Path(__file__).resolve()) if executable is None else str(executable)
                self.process=subprocess.Popen([sys.executable,path,'--worker-fd',str(child.fileno())],
                    pass_fds=(child.fileno(),),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,env=env)
                self.sock=parent
            except BaseException:
                parent.close(); raise
            finally: child.close()
        except (OSError,ValueError,TypeError):
            self.error='worker_start_failed'

    def submit(self, datagram):
        """Try once; full queue, failed worker and oversized messages are skips."""
        self.submitted+=1
        try:
            if self.sock is None or self.process is None or len(datagram)>MAX_DATAGRAM:
                self.skipped+=1; return
            sent=self.sock.sendmsg((b'\x01',datagram))
            if sent!=len(datagram)+1: raise OSError('partial datagram')
        except Exception:
            self.skipped+=1
        else:
            self.queued+=1

    def finish(self):
        """Stop after forwarding ends; never claim missing counters as zero."""
        summary={'enabled':True,'submitted':self.submitted,'queued':self.queued,
                 'skipped':self.skipped,'status':'incomplete','counts':None,'pending':None,
                 'unconfirmed':self.queued,'limits':None,'error':self.error}
        if self.sock is None or self.process is None: return summary
        try:
            self.sock.settimeout(SHUTDOWN_SECONDS/2)
            try: self.sock.send(b'\x00')
            except OSError: summary['error']='worker_stop_queue_full'
            try: output,_=self.process.communicate(timeout=SHUTDOWN_SECONDS)
            except subprocess.TimeoutExpired:
                self.process.kill(); self.process.communicate()
                summary['error']='worker_stop_timeout'; return summary
            if self.process.returncode:
                summary['error']='worker_failed'; return summary
            try:
                result=json.loads(output)
                counts=result['counts']
                total=sum(counts[k] for k in ('parsed','unknown','unsupported','errors'))
                if any(type(counts[k]) is not int or counts[k]<0 for k in counts) or total!=self.queued:
                    raise ValueError('invalid worker accounting')
            except (KeyError,TypeError,ValueError,json.JSONDecodeError):
                summary['error']='invalid_worker_result'; return summary
            summary.update(status='complete',counts=counts,pending=0,unconfirmed=0,
                           limits=result.get('limits'),error=None)
            return summary
        finally:
            self.sock.close(); self.sock=None


def worker(fd):
    """Inspect sequentially and emit aggregate metadata only, never names."""
    limits={'nice_applied':False,'cpu_seconds_limit':None}
    try: os.nice(10); limits['nice_applied']=True
    except (AttributeError,OSError): pass
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU,(2,2)); limits['cpu_seconds_limit']=2
    except (ImportError,OSError,ValueError): pass
    sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
    import quic_observer
    counts={'parsed':0,'unknown':0,'unsupported':0,'errors':0,
            'v1':0,'v2':0,'sni_present':0,'sni_matches':0,'ech_extension':0}
    try:
        names=json.loads(os.environ.get('QUIC_OBSERVER_NAMES','[]'))
        quic_observer.inspect_datagram(b'',names)  # validate configuration without a key operation
        try: crypto=quic_observer.NativeCrypto()
        except quic_observer.CryptoUnavailable: crypto=None
    except (ValueError,TypeError,json.JSONDecodeError):
        return 2
    with socket.socket(fileno=fd) as sock:
        while True:
            message=sock.recv(MAX_DATAGRAM+2)
            if message==b'\x00': break
            if not message.startswith(b'\x01'):
                counts['errors']+=1; continue
            if crypto is None:
                counts['unsupported']+=1; continue
            try:
                result=quic_observer.inspect_datagram(message[1:],names,crypto=crypto)
                status=result.get('status')
                if status not in ('parsed','unknown','unsupported'): raise ValueError('invalid status')
                counts[status]+=1
                if result.get('version') in ('v1','v2'): counts[result['version']]+=1
                for key in ('sni_present','ech_extension'):
                    if result.get(key) is True: counts[key]+=1
                if result.get('sni_match') is True: counts['sni_matches']+=1
            except Exception:
                counts['errors']+=1
    print(json.dumps({'counts':counts,'limits':limits},sort_keys=True),flush=True)
    return 0


if __name__=='__main__':
    if len(sys.argv)!=3 or sys.argv[1]!='--worker-fd': raise SystemExit('worker only')
    raise SystemExit(worker(int(sys.argv[2])))
