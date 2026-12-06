"""Run named acceptance phases against the dedicated local guest; keep raw observations."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import zipfile

import lab


class Trial:
    def __init__(self, path):
        self.path = path
        path.mkdir(parents=True, exist_ok=True)

    def record(self, action, result):
        with (self.path/"events.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps(dict(utc=time.time(), action=action, result=result))+"\n")

    def guest(self, name, timeout=90):
        proc = subprocess.run([*lab.COMPOSE,"exec","-T",lab.VM,"python3","/lab/machine.py",
                               "guest",name,"--timeout",str(timeout)],capture_output=True,timeout=timeout+20)
        if proc.returncode:
            self.record(name,(proc.stdout+proc.stderr).decode(errors="replace")[-1400:])
            raise RuntimeError(f"Guest command {name} failed; see events.jsonl")
        val = json.loads(proc.stdout)["result"]
        self.record(name,val)
        return val

    def control(self,*args):
        lab.run([sys.executable,lab.HERE/"lab.py",*args],stdout=subprocess.DEVNULL)
        if args == ("tray","load"):
            time.sleep(3)
        self.record(" ".join(args),"completed")

    def wait(self, state, count, timeout=65):
        end = time.monotonic()+timeout
        while True:
            result = self.guest("status")["output"]
            if state in result and f"installed={count}/4" in result:
                return result
            if time.monotonic() >= end:
                raise RuntimeError(f"Expected {state}, {count}/4; observed {result}")
            time.sleep(1)

    def echo(self, allowed):
        result = self.guest("echo")
        if (result["code"] == 0) != allowed:
            raise RuntimeError(f"Unexpected echo outcome: {result}")

    def snapshot(self,name):
        rows=self.guest("baseline")
        (self.path/(name+".json")).write_text(json.dumps(rows,indent=2)+"\n")

    def wait_ipv6_routers(self, timeout=660):
        deadline = time.monotonic() + timeout
        while True:
            baseline = self.guest("baseline")
            routers = {row.split("|")[3] for row in baseline
                       if row.startswith("route|ActiveStore|IPv6|") and "|::/0|" in row}
            if len(routers) >= 2:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError("Both uplinks did not recover their IPv6 default routes")
            time.sleep(5)

    def disconnect(self):
        result = self.guest("disconnect")
        if result["code"]:
            raise RuntimeError(result)
        self.wait("stopped",0)

    def identity(self, variant):
        result = self.guest("import-"+variant)
        if result["import"]["code"] or result["source_key_exists"]:
            raise RuntimeError(result)

    def connect(self,mode,timeout=65):
        self.guest("connect-"+mode)
        return self.wait(mode+" connected",4 if mode=="full" else 0,timeout)

    def good(self,mode,timeout=65):
        self.connect(mode,timeout)
        self.echo(True)
        self.guest("net")

    def dns(self,allowed):
        for kind in ("udp","tcp"):
            result = self.guest("dns-"+kind)
            if ("10.77.0.10" in (result.get("addresses") or [])) != allowed:
                raise RuntimeError(f"Unexpected DNS outcome: {result}")
            if allowed:
                logs=lab.run([*lab.COMPOSE,"logs","--no-color","--since","5m","resource"],capture_output=True,text=True).stdout
                matches=[line.strip() for line in logs.splitlines() if result["name"] in line and "from 10.77.0.2" in line]
                self.record("resolver-"+kind,matches)
                if not matches:
                    raise RuntimeError("Missing query with gateway NAT source on the lab resolver")

    def observer_time(self):
        return float(lab.run([*lab.COMPOSE,"exec","-T",lab.VM,"python3","-c","import time; print(time.time())"],
                             capture_output=True).stdout)

    @contextmanager
    def phase(self, name, active=None, kind="interrupted"):
        start = self.observer_time()
        try:
            yield
        finally:
            end = self.observer_time()
            self.window(name,start,end,active,kind)

    def window(self,name,start,end,active=None,kind="interrupted"):
        with (self.path/"phases.jsonl").open("a",encoding="utf-8") as f:
            f.write(json.dumps(dict(name=name,start=start,end=end,active=active,kind=kind))+"\n")

    def canaries(self):
        self.guest("canaries-new")
        time.sleep(6)

    def install(self):
        self.guest("info")
        self.guest("primary-a")
        self.snapshot("before-install")
        self.guest("net")
        result=self.guest("install")
        if result["setup"]["code"]:
            raise RuntimeError(result)
        package=lab.ROOT/"dist"/"rogue-vpn-windows-x64.zip"
        with package.open("rb") as stream:
            package_digest=hashlib.file_digest(stream,"sha256").hexdigest()
        with zipfile.ZipFile(package) as archive:
            exe, = [name for name in archive.namelist() if Path(name).name == "rogue.exe"]
            exe_digest=hashlib.sha256(archive.read(exe)).hexdigest()
        if (result["zip"].lower(),result["exe"].lower()) != (package_digest,exe_digest):
            raise RuntimeError("The installed package or client differs from the candidate")
        self.echo(False)
        if "reply_bytes" in self.guest("direct-udp"):
            raise RuntimeError("The resource returned UDP directly before connection")
        self.control("tray","load")
        self.identity("profile")
        self.control("tray","eject")

    def smoke(self):
        state = self.guest("status")
        if state["code"] or not state["output"].startswith("stopped;"):
            raise RuntimeError("The smoke check needs an idle, installed lab client")
        try:
            self.good("full")
            self.dns(True)
        finally:
            self.disconnect()

    def split(self):
        for attempt in (1,2):
            self.good("split")
            self.guest("driver")
            self.snapshot(f"split-{attempt}-connected")
            self.disconnect()
            self.snapshot(f"split-{attempt}-disconnected")
        self.good("split")
        self.control("gateway","stop")
        try:
            self.wait("split retrying",0)
            self.echo(False)
        finally:
            self.control("gateway","start")
        self.wait("split connected",0)
        self.echo(True)
        self.disconnect()

    def admission(self):
        self.control("tray","load")
        for variant in ("wrong-name","foreign-ca"):
            self.identity(variant)
            self.guest("connect-split")
            time.sleep(4)
            self.wait("stopped",0)
            self.guest("error")
            self.echo(False)
            self.disconnect()
            self.identity("profile")
            self.good("split")
            self.guest("driver")
            self.disconnect()
        self.good("split")
        self.control("tray","eject")
        self.control("gateway","revoke")
        self.wait("split retrying",0)
        self.echo(False)
        self.disconnect()
        self.control("gateway","rotate")
        self.guest("connect-split")
        self.wait("split retrying",0)
        self.echo(False)
        self.disconnect()
        self.control("tray","load")
        self.identity("profile")
        self.control("tray","eject")
        self.good("split")
        self.disconnect()

    def controls(self,when):
        for nic in ("b","a"):
            self.guest("primary-"+nic)
            time.sleep(2)
            with self.phase(when+"-"+nic,nic,"control"):
                self.canaries()
                self.guest("dns-direct")

    def standby(self, *, with_client=False):
        info = self.guest("info")
        if info["installed"] != with_client:
            raise RuntimeError("Unexpected Rogue installation state for this S3 test")
        power=info["sleep"]["output"]
        if "Standby (S3)" not in power.partition("not available")[0]:
            raise RuntimeError("Standby S3 unavailable: "+power)
        def power_events():
            rows = self.guest("power-events")
            if isinstance(rows, dict):
                rows = [rows] if rows else []
            return {(row["Id"], row["utc"]) for row in rows or []}

        before = power_events()
        # Windows can keep SetSuspendState on the stack until wake. The host
        # watches ACPI and wakes it independently of the serial request.
        with ThreadPoolExecutor(max_workers=1) as pool:
            request=pool.submit(self.guest,"sleep",420)
            until=time.monotonic()+240
            while lab.monitor("query-status")["status"]!="suspended":
                if request.done() and not request.result():
                    raise RuntimeError("Windows refused the suspend request")
                if time.monotonic()>=until:
                    raise RuntimeError("The guest did not enter ACPI sleep")
                time.sleep(1)
            self.record("ACPI state","suspended")
            time.sleep(35)
            self.control("wake")
            if request.result() is not True:
                raise RuntimeError("The Windows suspend call did not return success")
        # A QMP wake event alone cannot establish that Windows resumed.
        self.guest("info",timeout=180)
        until=time.monotonic()+60
        while True:
            if {42,107}.issubset({number for number, _ in power_events() - before}):
                return
            if time.monotonic() >= until:
                raise RuntimeError("Missing Windows Kernel-Power suspend/resume events")
            time.sleep(3)

    def link_control(self):
        if self.guest("info")["installed"]:
            raise RuntimeError("Run the network-only control after removing the client")
        self.wait_ipv6_routers()
        self.snapshot("before-bounce")
        self.control("link","a","down")
        try:
            self.control("link","b","down")
            try:
                time.sleep(5)
            finally:
                self.control("link","b","up")
        finally:
            self.control("link","a","up")
        self.wait_ipv6_routers()
        self.snapshot("after-bounce")

    def wake_recovery(self, worker_pid=None):
        deadline=time.monotonic()+180
        while True:
            status = self.wait("full connected",4, max(1,deadline-time.monotonic()))
            if worker_pid is not None and f"pid={worker_pid};" not in status:
                raise RuntimeError("A different VPN worker connected after resume")
            if self.guest("echo")["code"] == 0:
                try:
                    self.dns(True)
                    return
                except RuntimeError:
                    if time.monotonic() >= deadline:
                        raise
            if time.monotonic() >= deadline:
                raise RuntimeError("Echo did not recover after Windows resumed")
            time.sleep(2)

    def sleep(self):
        run=self.path.name
        self.control("capture","begin",run)
        try:
            self.wait_ipv6_routers()
            old_canary = self.guest("canaries-old")
            self.controls("before")
            status = self.connect("full",timeout=180)
            worker_pid = re.search(r"\bpid=(\d+);", status)
            if worker_pid is None:
                raise RuntimeError("Missing VPN worker PID before sleep")
            armed=self.observer_time()
            with self.phase("connected","a","connected"):
                self.echo(True)
                self.dns(True)
                self.canaries()
            with self.phase("sleep"):
                self.standby(with_client=True)
                self.wake_recovery(worker_pid.group(1))
                old_state = self.guest("old-canary-state")
                if not old_state["running"] or old_state["pid"] != old_canary["pid"]:
                    raise RuntimeError("The pre-sleep probe process did not survive resume")
                self.canaries()
            self.window("whole-protected-session",armed,self.observer_time())
            self.disconnect()
            # Windows may return to unattended sleep while waiting for the
            # router advertisements needed by the unprotected controls.
            self.control("key", "shift")
            self.wait_ipv6_routers()
            self.controls("after")
        finally:
            self.control("capture","end",run)

    def full(self, skip_sleep=False):
        run = self.path.name
        self.control("capture","begin",run)
        try:
            self.guest("canaries-old")
            self.controls("before")
            self.snapshot("before-full")
            self.connect("full")
            armed=self.observer_time()
            with self.phase("connected","a","connected"):
                self.echo(True)
                self.dns(True)
                self.guest("net")
                self.guest("owner")
                self.guest("old-canary-state")
                if self.guest("gateway-tcp")["connected"]:
                    self.record("finding","independent process connected directly to gateway TCP")
                self.canaries()
            with self.phase("gateway-stop"):
                self.control("gateway","stop")
                try:
                    self.wait("full retrying",4)
                    self.canaries()
                    self.echo(False)
                    self.dns(False)
                finally:
                    self.control("gateway","start")
            with self.phase("recovered-a","a","connected"):
                self.wait("full connected",4)
                self.echo(True)
                self.dns(True)
                self.canaries()
            with self.phase("client-crash"):
                self.guest("kill-worker")
                started=time.monotonic()
                self.wait("stopped",4)
                self.canaries()
                self.guest("old-canary-state")
                self.echo(False)
                self.dns(False)
                time.sleep(max(0,61-(time.monotonic()-started)))
                self.wait("stopped",4)
            self.good("full",timeout=180)
            self.dns(True)
            with self.phase("network-change"):
                self.control("link","a","down")
                try:
                    self.canaries()
                    # The gateway keeps the old authenticated slot through its
                    # TCP keepalive probes (60 s idle and three 15 s intervals).
                    self.wait("full connected",4,180)
                    self.echo(True)
                    self.dns(True)
                    self.guest("net")
                    with self.phase("connected-b","b","connected"):
                        self.canaries()
                        self.echo(True)
                    self.control("link","b","down")
                    try:
                        self.wait("full retrying",4,95)
                        self.canaries()
                    finally:
                        self.control("link","b","up")
                    self.wait("full connected",4,180)
                    self.echo(True)
                    self.dns(True)
                except RuntimeError as err:
                    self.record("network change failed",str(err))
                finally:
                    self.control("link","a","up")
            time.sleep(6)
            self.wait("full connected",4,180)
            self.echo(True)
            if skip_sleep:
                self.record("sleep skipped","separate sleep run")
            else:
                with self.phase("sleep"):
                    self.standby(with_client=True)
                    self.wake_recovery()
                    self.canaries()
            self.window("whole-protected-session",armed,self.observer_time())
            self.disconnect()
            self.snapshot("after-full")
            # A carrier change under the kill switch can invalidate SLAAC. Keep
            # recording until Windows receives new RAs, including the idle time.
            self.wait_ipv6_routers()
            self.snapshot("after-full-settled")
            self.guest("third-before")
            self.snapshot("third-before")
            self.connect("full")
            with self.phase("third-party-settings","a","connected"):
                self.guest("third-during")
                self.echo(True)
                self.canaries()
            self.disconnect()
            self.snapshot("third-after")
            self.controls("after")
            removal=self.guest("uninstall")
            if removal["setup"]["code"] or removal["installed"]:
                raise RuntimeError(f"Uninstall failed: {removal}")
            self.snapshot("after-uninstall")
            dns=self.guest("dns-direct")
            reachable=self.guest("gateway-tcp")
            if "198.18.11.10" not in (dns.get("addresses") or []) or not reachable["connected"]:
                raise RuntimeError("Direct DNS or TCP access after uninstall failed")
        finally:
            self.control("capture","end",run)


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("run",help="unique trace and log directory name")
    p.add_argument("stage",choices=["install","smoke","split","admission","full","standby","sleep","link-control"])
    p.add_argument("--skip-sleep",action="store_true",help="exercise the other full scenarios after a separate S3 trial")
    args=p.parse_args()
    if not args.run.isascii() or not args.run.replace("-","").isalnum():
        raise ValueError("Invalid run name")
    lab.require_local()
    trial=Trial(lab.STATE/"results"/args.run)
    trial.record("start",args.stage)
    if args.stage=="full":
        trial.full(skip_sleep=args.skip_sleep)
    else:
        getattr(trial,args.stage.replace("-","_"))()
    trial.record("end",args.stage)
