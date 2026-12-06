"""Install a candidate on a disposable ROGUE-QA and check the isolated gateway or VPS."""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import uuid

import lab


def bind(path, target, writable=False):
    source = path.resolve(strict=True)
    if "," in str(source):
        raise ValueError(f"Docker bind paths must not contain commas: {source}")
    return ["--mount", f"type=bind,source={source},target={target}" + ("" if writable else ",readonly")]


def docker(*args, **kwargs):
    return lab.run([*lab.DOCKER, *args], **kwargs)


def live_target(profile):
    if profile is None:
        pointer = lab.STATE / "live-profile.path"
        if not pointer.is_file():
            raise ValueError("Supply --profile PATH to the issued client profile.json")
        profile = Path(pointer.read_text(encoding="utf-8-sig").strip())
    profile = profile.resolve(strict=True)
    p = json.loads(profile.read_text(encoding="utf-8-sig"))
    addr = ipaddress.IPv4Address(p["endpoint"])
    port = p.get("port") or 4433
    if not addr.is_global or addr.is_multicast or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("The live profile needs a public unicast IPv4 endpoint and a TCP port")
    mounts = bind(profile, "/client/profile.json")
    for field, name in (("ca", "ca.crt"), ("certificate", "peer.crt"), ("key", "peer.key")):
        file = (profile.parent / p[field]).resolve(strict=True)
        if not file.is_relative_to(profile.parent) or not file.is_file() or file.stat().st_size > 65536:
            raise ValueError(f"Invalid client profile file: {field}")
        mounts += bind(file, "/client/" + name)
    return "bridge", ["--env", f"ROGUE_LIVE_ENDPOINT={addr}", "--env", f"ROGUE_LIVE_PORT={port}", *mounts]


def main(args):
    lab.require_local()
    vm = lab.run([*lab.COMPOSE, "ps", "-aq", "vm"], capture_output=True, text=True).stdout.strip()
    if not vm:
        raise RuntimeError("The local acceptance VM and its clean snapshot must exist")
    source = json.loads(docker("inspect", vm, capture_output=True).stdout)[0]
    seed, = [m["Name"] for m in source["Mounts"] if m["Destination"] == "/disk" and m["Type"] == "volume"]
    gateway_image = None
    if args.target == "vps":
        network, mounts = live_target(args.profile)
    else:
        if args.profile:
            raise ValueError("--profile is only used for the VPS")
        network, = source["NetworkSettings"]["Networks"]
        if not json.loads(docker("network", "inspect", network, capture_output=True).stdout)[0]["Internal"]:
            raise RuntimeError("The isolated VM requires an internal Docker network")
        lab.run([*lab.COMPOSE, "start", "issuer", "gateway", "resource"])
        gateway = lab.run([*lab.COMPOSE, "ps", "-q", "gateway"], capture_output=True, text=True).stdout.strip()
        gateway_image = docker("inspect", "--format", "{{.Image}}", gateway, capture_output=True, text=True).stdout.strip()
        mounts = bind(lab.STATE / "identity.iso", "/lab-peer.iso")
        if args.target in ("ru-direct", "benchmark", "direct-rate"):
            mounts += bind(lab.ROOT / "lab/vps_server/fixture.py", "/direct-echo.py")
        if args.target in ("benchmark", "direct-rate"):
            mounts += bind(lab.ROOT / "state/candidates/ru-perf/rate.exe", "/bench/rate.exe")
    mounts += bind(lab.HERE, "/lab") + bind(lab.HERE.parent / "live-baseline.ps1", "/live-baseline.ps1")
    mounts += bind(lab.STATE / "windows11.iso", "/media/lab/windows11.iso") + bind(args.archive, "/candidate.zip")
    now = datetime.now(timezone.utc)
    path = lab.STATE / "results" / (args.target + "-" + now.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
    path.mkdir(parents=True)
    report = path / "report.json"
    print(report, flush=True)
    def git(*cmd):
        return lab.run(["git", "-C", lab.ROOT, *cmd], capture_output=True, text=True).stdout.strip()
    with args.archive.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    archive = args.archive.resolve()
    data = dict(target=args.target, start_utc=now.isoformat(), outcome="running", stage="create",
                git_commit=git("rev-parse", "HEAD"), worktree_dirty=bool(git("status", "--porcelain")),
                archive=str(archive.relative_to(lab.ROOT)) if archive.is_relative_to(lab.ROOT) else archive.name,
                zip_sha256=digest, vm_image=source["Image"], gateway_image=gateway_image)
    report.write_text(json.dumps(data, indent=2) + "\n")
    cid = rate = None
    try:
        if args.target in ("benchmark", "direct-rate"):
            data["rounds"] = args.rounds
            data["verify_after"] = args.verify_after
            data["no_ru_routes"] = args.no_ru_routes
            report.write_text(json.dumps(data, indent=2) + "\n")
        if args.target == "benchmark":
            resource = lab.run([*lab.COMPOSE, "ps", "-q", "resource"], capture_output=True, text=True).stdout.strip()
            image = docker("inspect", "--format", "{{.Image}}", resource, capture_output=True, text=True).stdout.strip()
            rate = docker("run", "-d", "--rm", "--pull=never", "--read-only", "--cap-drop", "ALL",
                          "--security-opt", "no-new-privileges", "--network", "container:" + resource,
                          *bind(lab.HERE / "rate_server.py", "/rate.py"), "--entrypoint", "python3",
                          image, "-B", "/rate.py", capture_output=True, text=True).stdout.strip()
        cid = docker("create", "--name", "rogue-qa-candidate", "--pull=never", "--network", network,
                     "--device", "/dev/kvm", "--device", "/dev/net/tun", "--cap-add", "NET_ADMIN",
                     "--security-opt", "no-new-privileges", "--sysctl", "net.ipv4.ip_forward=1",
                     "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "--sysctl", "net.ipv6.conf.all.forwarding=1",
                     "--env", "ROGUE_DISPOSABLE_TRIAL=1",
                     "--mount", f"type=volume,source={seed},target=/disk,readonly",
                     "--tmpfs", "/run/live-peer:mode=0700,size=8m", *mounts, *bind(path, "/results", True),
                     "--entrypoint", "/bin/sh", source["Image"], "/lab/router.sh", stdout=subprocess.PIPE,
                     text=True).stdout.strip()
        docker("start", cid, stdout=subprocess.DEVNULL)
        docker("exec", cid, "python3", "/lab/candidate_trial.py", timeout=1800 if args.target == "benchmark" else 900)
    finally:
        # Release the specific container even if the guest stopped while
        # writing evidence or another candidate already owns the fixed name.
        removed = False
        try:
            if cid:
                docker("rm", "-f", cid, stdout=subprocess.DEVNULL)
                removed = True
            if rate:
                docker("rm", "-f", rate, stdout=subprocess.DEVNULL)
        finally:
            data = json.loads(report.read_text())
            data["container_removed"] = removed
            if data["outcome"] == "running" or not removed:
                data["outcome"] = "failed"
            data["finish_utc"] = datetime.now(timezone.utc).isoformat()
            report.write_text(json.dumps(data, indent=2) + "\n")
    if data["outcome"] != "passed":
        raise RuntimeError(f"Incomplete candidate report: {report}")
    print("PASS", report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["isolated", "ru-direct", "benchmark", "direct-rate", "vps"])
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--rounds", type=int, choices=range(1, 9), default=4)
    parser.add_argument("--verify-after", action="store_true", help="run ru-direct acceptance after the benchmark")
    parser.add_argument("--no-ru-routes", action="store_true", help="require the full-mode route count in ru-direct")
    parser.add_argument("--archive", type=Path, default=lab.ROOT / "dist/rogue-vpn-windows-x64.zip")
    main(parser.parse_args())
