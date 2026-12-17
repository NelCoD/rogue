"""Exercise live device removal against local, isolated Linux containers."""
import argparse
from contextlib import ExitStack, closing
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from local_docker import require_local_endpoint

IMAGE = "rogue-revocation:qa"
PROTOCOLS = ("tcp", "udp", "dns")
LAB = ("python", "/lab/lab.py")


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def docker(*args, data=b""):
    result = subprocess.run(["docker", *args], input=data, capture_output=True, timeout=40)
    if result.returncode:
        # Never include invitations, panel replies or test key material in reports.
        message = result.stderr.decode(errors="replace").strip().splitlines()
        hint = message[-1][:160] if message and args[0] != "exec" else ""
        if args[0] == "exec" and message and message[-1].startswith("RuntimeError: management HTTP status "):
            hint = message[-1]
        raise RuntimeError(f"docker {' '.join(args[:2])} failed ({result.returncode}) {hint}")
    return result.stdout.decode().strip()


def build(path):
    env = dict(os.environ, GOOS="linux", GOARCH="amd64", CGO_ENABLED="0", GOPROXY="off",
               GOWORK="off", GOTOOLCHAIN="go1.27.4")
    for folder, target, binary in (
        ("server/control", ".", "betty-control"),
        ("server/go", ".", "rogue-go"),
        ("server/go", "./cmd/betty-ssh-keys", "betty-ssh-keys"),
        ("client/sshtransport", "../../tests/revocation/probe.go", "probe"),
    ):
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                        "-ldflags=-s -w", "-o", path / binary, target],
                       cwd=ROOT / folder, env=env, check=True, timeout=240)
    for source in (HERE / "lab.py", HERE / "echo.py", ROOT / "server/control/02-betty-tunnel.conf"):
        shutil.copyfile(source, path / source.name)


class Probe:
    def __init__(self, container):
        self.process = subprocess.Popen(["docker", "exec", "-i", container, "/lab/probe"],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL)
        self.replies = queue.Queue()
        self.thread = threading.Thread(target=self.read, daemon=True)
        self.thread.start()

    def read(self):
        try:
            for line in self.process.stdout:
                if line.startswith(b"QA "):
                    self.replies.put(json.loads(line[3:]))
        finally:
            self.replies.put(None)

    def request(self, op, link=""):
        self.process.stdin.write(json.dumps(dict(op=op, link=link)).encode() + b"\n")
        self.process.stdin.flush()
        try:
            result = self.replies.get(timeout=22)
        except queue.Empty:
            raise TimeoutError(f"probe timeout during {op}") from None
        check(result is not None, f"probe exited during {op}")
        return result

    def call(self, op, link="", *, denied=False):
        result = self.request(op, link)
        if denied:
            check(result == dict(ok=False, denied=True), f"{op} did not return an explicit denial")
        else:
            check(result.get("ok") is True, f"{op} failed ({result.get('error', 'denied')})")
        return result

    def start(self):
        # A newly registered device may wait one feed poll before admission.
        # Do not retry a live relay, a failed exchange or an unexpected error.
        deadline = time.monotonic() + 12
        while True:
            result = self.request("start")
            if result.get("ok") is True:
                return
            waiting = result.get("refused_by") == "gateway" or result.get("error") == "not_listening"
            check(waiting and time.monotonic() < deadline,
                  f"start failed ({result.get('error') or result.get('refused_by')})")
            time.sleep(0.5)

    def check_refusal(self, mode):
        expected = "openssh" if mode == "ssh" else "gateway"
        result = self.request("admit")
        check(result == dict(ok=False, refused_by=expected), f"missing explicit refusal by {expected}")
        return expected

    def close(self):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=6)
        except (BrokenPipeError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait(timeout=5)
        finally:
            self.thread.join(timeout=2)
            self.process.stdout.close()


def launch(stack, mode, path):
    name = "betty-qa-" + uuid.uuid4().hex[:12]
    network = docker("network", "create", "--internal", "--subnet", "10.245.9.0/24", name)
    stack.callback(docker, "network", "rm", network)
    control = docker("network", "create", "--internal", "--subnet", "192.0.2.0/28", name + "-control")
    stack.callback(docker, "network", "rm", control)
    volume = docker("volume", "create", "--driver", "local", "--opt", "type=tmpfs",
                    "--opt", "device=tmpfs", "--opt", "o=size=16m,mode=0700", name)
    stack.callback(docker, "volume", "rm", volume)

    def container(index, *options):
        extra = []
        if index in (2, 3, 4):
            extra += ["--mount", f"type=volume,src={volume},dst=/qa,volume-nocopy"]
        if index == 3:
            extra += ["--cap-add", "NET_ADMIN"]
        cid = docker("create", "--pull=never", "--name", f"{name}-{index}",
                     "--network", network, "--ip", f"10.245.9.{index}", "--tmpfs", "/run",
                     "--mount", f"type=bind,src={path},dst=/lab,readonly", *extra, *options, IMAGE)
        stack.callback(docker, "rm", "-f", cid)
        docker("start", cid)
        if index != 10:
            docker("network", "connect", "--ip", f"192.0.2.{index}", control, cid)
        return cid

    panel = container(2)
    docker("exec", panel, *LAB, "setup", mode)
    docker("exec", "-d", panel, *LAB, "panel")
    echo = container(10)
    docker("exec", "-d", echo, "python", "/lab/echo.py")
    if mode == "ssh":
        bridge = container(4)
        docker("exec", "-d", bridge, *LAB, "sshd")
    gateway = container(3, "--device", "/dev/net/tun", "--sysctl", "net.ipv4.ip_forward=1",
                        "--tmpfs", "/var/log/rogue")
    if mode == "ssh":
        docker("exec", gateway, "ip", "route", "replace", "default", "via", "10.245.9.4")
    return panel, gateway, container(5), echo


def manage(panel, op, **args):
    data = json.dumps(dict(Op=op, **args)).encode()
    return json.loads(docker("exec", "-i", panel, *LAB, "manage", data=data))


def wait_listener(container, port):
    deadline = time.monotonic() + 10
    while not docker("exec", container, "ss", "-Hlnt4", f"sport = :{port}"):
        check(time.monotonic() < deadline, f"listener {port} did not start")
        time.sleep(0.1)


def state(gateway, echo, device):
    interfaces = json.loads(docker("exec", gateway, "ip", "-j", "link", "show"))
    tun = any(entry["ifname"] == f"rogue{device['slot']}" for entry in interfaces)
    flows = docker("exec", gateway, "conntrack", "-L", "-f", "ipv4", "--orig-src", device["address"])
    # TCP terminates at the gateway. Its outbound socket has no TUN source.
    tcp = docker("exec", echo, "ss", "-Hnt4", "state", "established", "sport = :8080")
    return dict(tun=tun, flows=len(flows.splitlines()), echo_tcp=len(tcp.splitlines()))


def snapshot(probe):
    now = probe.call("stats")
    check(not now["stopped"] and now["errors"] == 0, "unexpected interruption of active client")
    return now


def progress(probe, before):
    deadline = time.monotonic() + 3
    while True:
        now = snapshot(probe)
        stalled = [field for field in PROTOCOLS if now[field] <= before[field]]
        if not stalled:
            return now
        check(time.monotonic() < deadline, f"stalled traffic: {stalled}")
        time.sleep(0.05)


def check_firewall(gateway):
    rules = docker("exec", gateway, "nft", "-j", "list", "chain", "ip", "rogue_gateway", "forward")
    check(any(expr.get("jump", {}).get("target") == "from_peer"
              for entry in json.loads(rules)["nftables"]
              for expr in entry.get("rule", {}).get("expr", [])), "missing peer forwarding chain")


def exercise(stack, mode, path):
    print(mode, "starting containers", flush=True)
    panel, gateway, clients, echo = launch(stack, mode, path)
    issued = manage(panel, "create", Name="QA", Hours=1, Limit=2, Mbps=100, Routes=["qa"])
    a, b, c = [stack.enter_context(closing(Probe(clients))) for _ in range(3)]
    old_link = issued["Link"]
    first = a.call("enroll", old_link)
    live = b.call("enroll", old_link)
    check(first["slot"] != live["slot"] and first["pin"] != live["pin"], "duplicate grant")
    c.call("enroll", old_link, denied=True)
    print(mode, "enrolled two devices, third denied", flush=True)
    docker("exec", "-d", gateway, *LAB, "gateway", mode)
    wait_listener(gateway, 4433)
    a.start()
    b.start()
    baseline = snapshot(a)
    neighbor = snapshot(b)
    check_firewall(gateway)
    initial = state(gateway, echo, first)
    check(initial == dict(tun=True, flows=2, echo_tcp=2), "unexpected live device state")
    neighbor = progress(b, neighbor)
    progress(a, baseline)
    print(mode, "removing one active device", flush=True)
    start = time.monotonic()
    manage(panel, "remove", ID=first["pin"])
    ack = time.monotonic()
    deadline = ack + 12
    while not a.call("stats")["stopped"]:
        check(time.monotonic() < deadline, "revoked relay still active")
        time.sleep(0.05)
    stopped = time.monotonic()
    while True:
        final = state(gateway, echo, first)
        if final == dict(tun=False, flows=0, echo_tcp=1):
            break
        check(time.monotonic() < deadline, f"stale device state: {final}")
        time.sleep(0.1)
    cleared = time.monotonic()
    check(cleared <= deadline, "revocation deadline exceeded")
    check_firewall(gateway)
    after = progress(b, snapshot(b))
    check(set(manage(panel, "list")["devices"]) == {live["pin"]}, "unexpected panel registry")
    source = a.check_refusal(mode)
    a.call("refresh", denied=True)
    a.call("enroll", old_link, denied=True)
    c.call("enroll", old_link, denied=True)
    b.call("refresh")
    print(mode, "old credentials refused, issuing a new invitation", flush=True)
    new_link = manage(panel, "invite", ID=issued["User"], Hours=1)["Link"]
    replacement = c.call("enroll", new_link)
    check(replacement["slot"] == first["slot"] and replacement["pin"] != first["pin"]
          and replacement["address"] == first["address"],
          "slot not reassigned to a new certificate")
    c.start()
    new_baseline = snapshot(c)
    a.check_refusal(mode)
    check(set(manage(panel, "list")["devices"]) == {live["pin"], replacement["pin"]},
          "unexpected devices after replacement")
    reused = state(gateway, echo, replacement)
    check(reused == initial, "device state did not recover after slot reuse")
    current = progress(b, snapshot(b))
    new_stats = progress(c, new_baseline)
    return dict(transport=mode, removal_ack_ms=round((ack - start) * 1000),
                stopped_after_ack_ms=round((stopped - ack) * 1000),
                cleanup_confirmed_after_ack_ms=round((cleared - ack) * 1000),
                before=initial, after=final, reused=reused, neighbor_before=neighbor, neighbor_after_cleanup=after,
                neighbor_after_reuse=current, replacement=new_stats, refused_by=source, old_refresh_denied=True,
                stale_link_denied=True, device_limit_enforced=True, slot_reused=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["tls", "ssh", "both"], default="both")
    parser.add_argument("--output", type=Path, help="write the successful results to a new JSON file")
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error("output already exists")
    require_local_endpoint(lambda cmd: subprocess.check_output(cmd, text=True).strip())
    docker("image", "inspect", IMAGE, "--format", "{{.Id}}")
    folder = ROOT / "state"
    folder.mkdir(exist_ok=True)
    results = []
    with tempfile.TemporaryDirectory(dir=folder, prefix="revocation-") as tmp:
        print("building Linux test binaries offline", flush=True)
        build(Path(tmp))
        for mode in (("tls", "ssh") if args.mode == "both" else (args.mode,)):
            with ExitStack() as stack:
                report = exercise(stack, mode, Path(tmp))
            results.append(report)
            print(json.dumps(report), flush=True)
    if args.output:
        with args.output.open("x", encoding="utf-8") as file:
            json.dump(results, file, indent=2)
            file.write("\n")


if __name__ == "__main__":
    main()
