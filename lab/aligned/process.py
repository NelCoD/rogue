"""Bounded, line-synchronised workload process for measurement checkpoints."""
import json
import select
import subprocess
import tempfile
import time


class HeldProcess:
    def __init__(self,argv,cwd=None,env=None):
        self.err=tempfile.TemporaryFile(mode='w+',encoding='utf-8')
        self.process=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                      stderr=self.err,text=True,bufsize=1)

    def event(self,expected,timeout=100):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            ready,_,_=select.select([self.process.stdout],[],[],min(.2,max(0,deadline-time.monotonic())))
            if ready:
                line=self.process.stdout.readline()
                if not line: break
                value=json.loads(line)
                if value.get('event')!=expected: raise RuntimeError('unexpected workload event')
                return value
            if self.process.poll() is not None: break
        self.err.seek(0); raise RuntimeError('workload event unavailable: '+self.err.read()[-1200:])

    def send(self,value):
        self.process.stdin.write(value+'\n'); self.process.stdin.flush()

    def finish(self):
        self.send('release')
        try:
            code=self.process.wait(timeout=20)
            if code:
                self.err.seek(0); raise RuntimeError('workload exited with error: '+self.err.read()[-1200:])
        finally:
            self.close()

    def close(self):
        if self.process.poll() is None:
            try: self.process.stdin.close()
            except (OSError,ValueError): pass
            try: self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill(); self.process.wait(timeout=5)
        for f in (self.process.stdin,self.process.stdout,self.err):
            try: f.close()
            except (OSError,ValueError): pass
