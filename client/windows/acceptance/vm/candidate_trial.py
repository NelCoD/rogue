"""Exercise a candidate inside a disposable container backed by the clean Windows snapshot."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import zipfile

import machine
from media import iso


def guest(op, timeout=60):
    p = subprocess.run([sys.executable, "/lab/machine.py", "guest", op, "--timeout", str(timeout)],
                       capture_output=True, timeout=timeout + 5)
    if p.returncode:
        raise RuntimeError(f"No successful serial reply to {op}")
    return json.loads(p.stdout)["result"]


def wait_guest():
    deadline = time.monotonic() + 210
    while time.monotonic() < deadline:
        try:
            return guest("info", 8)
        except RuntimeError:
            time.sleep(2)
    raise TimeoutError("Windows did not answer the serial console")


def prepare(use_vps):
    seed = Path("/disk/win11-verified")
    disk = machine.DISK
    shutil.copytree(seed / "clean", disk / "current")
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b",
                    str(seed / "base.qcow2"), str(disk / "trial.qcow2")], check=True)
    iso(machine.MEDIA / "package.iso", "ROGUEPKG", {"release.zip": Path("/candidate.zip"),
                                                     "live-baseline.ps1": Path("/live-baseline.ps1")})
    if not use_vps:
        return
    refresh_console()


def refresh_console():
    if os.environ.get("ROGUE_DISPOSABLE_TRIAL") != "1" or machine.DISK != Path("/scratch/win11-verified"):
        raise RuntimeError("Guest console refresh requires a disposable overlay")
    subprocess.run([sys.executable, "/lab/media.py", "tools"], check=True)
    # WinPE only updates the serial console script on the new overlay.
    run_machine("launch", "trial-tools")
    for _ in range(16):
        machine.qmp("send-key", keys=[{"type": "qcode", "data": "spc"}])
        time.sleep(0.5)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            machine.qmp("query-status")
        except (ConnectionRefusedError, FileNotFoundError):
            events = (machine.MEDIA / "qmp-events.jsonl").read_text().splitlines()
            if any(json.loads(row).get("data", {}).get("reason") == "guest-shutdown" for row in events):
                return
            raise RuntimeError("WinPE exited without guest shutdown")
        time.sleep(2)
    raise TimeoutError("WinPE did not finish updating the live guest")


def run_machine(*args):
    subprocess.run([sys.executable, "/lab/machine.py", *args], check=True, timeout=180)


def load_profile(use_vps):
    if not use_vps:
        machine.qmp("blockdev-change-medium", id="cd-identity", filename="/lab-peer.iso", format="raw")
        try:
            time.sleep(3)
            imported = guest("import-profile")
            if imported["import"]["code"] or imported["source_key_exists"]:
                raise RuntimeError("Lab profile import failed")
        finally:
            eject()
        return
    # Only the four explicitly mounted client files are included. The ISO and
    # normalized JSON live in tmpfs. The regular VM cannot see this mount.
    temp = Path("/run/live-peer")
    profile = json.loads(Path("/client/profile.json").read_text(encoding="utf-8-sig"))
    profile.update(ca="ca.crt", certificate="peer.crt", key="peer.key")
    normalized = temp / "profile.json"
    normalized.write_text(json.dumps(profile))
    image = temp / "identity.iso"
    files = {name: Path("/client", name) for name in ("ca.crt", "peer.crt", "peer.key")}
    files["profile.json"] = normalized
    iso(image, "ROGUELIVE", files)
    machine.qmp("blockdev-change-medium", id="cd-identity", filename=str(image), format="raw")
    try:
        time.sleep(3)
        if guest("live-import") is not True:
            raise RuntimeError("Missing import confirmation")
    finally:
        eject()
        image.unlink()
        normalized.unlink()


def eject():
    machine.qmp("blockdev-open-tray", id="cd-identity", force=True)
    machine.qmp("blockdev-remove-medium", id="cd-identity")


def run(report, save):
    def stage(name):
        report["stage"] = name
        save()
        print(name, flush=True)

    stage("prepare-windows")
    use_vps = report["target"] == "vps"
    prepare(use_vps)
    stage("boot")
    run_machine("launch", "trial")
    info = wait_guest()
    if info["installed"] or not info["setup_finished"] or not info["secure_boot"]:
        raise RuntimeError("Expected the clean Windows snapshot with Secure Boot")
    report["windows_build"] = info["build"]
    stage("install")
    installed = guest("install", 120)
    with zipfile.ZipFile("/candidate.zip") as package:
        hashes = {name: hashlib.sha256(package.read(name)).hexdigest()
                  for name in ("rogue.exe", "echo-check.exe", "rogue-guard.dll", "wintun.dll")}
    if (installed["setup"]["code"] or installed["zip"].lower() != report["zip_sha256"] or
            installed["exe"].lower() != hashes["rogue.exe"]):
        raise RuntimeError("Installation or guest archive verification failed")
    stage("import")
    load_profile(use_vps)
    stage("connect")
    try:
        start = time.monotonic()
        guest("connect-full")
        while time.monotonic() - start < 80:
            status = guest("status")
            if not status["code"] and re.fullmatch(r"full connected pid=\d+; persistent WFP block filters installed=4/4", status["output"]):
                break
            time.sleep(1)
        else:
            raise RuntimeError(f"Gateway admission timed out. Last client status: {status['output']}")
        report["connected_after_s"] = round(time.monotonic() - start, 3)
        stage("verify")
        if not use_vps:
            echo = guest("echo")
            dns = {op: guest(op) for op in ("dns-udp", "dns-tcp")}
            report["observation"] = {"echo": echo, **dns}
            report["checks"] = {"echo": echo["code"] == 0,
                                **{op: "10.77.0.10" in (v.get("addresses") or []) for op, v in dns.items()}}
            if not all(report["checks"].values()):
                raise RuntimeError("Isolated echo or DNS failed")
            return
        sample = guest("live-check", 90)
        session = sample["session"]
        report["observation"] = sample
        report["checks"] = {
            "candidate": session["zip_sha256"] == report["zip_sha256"] and
                         all(session["installed_sha256"].get(k) == v for k, v in hashes.items()),
            "same_worker": status["output"] == session["status_before"] == session["status_after"],
            "vps_socket": session["established_gateway_tcp_for_worker"] == 1,
            "vps_route": bool(session["vps_route"] and not session["vps_route"]["is_rogue"]),
            "tunnel": bool(session["adapter"] and session["adapter"]["expected_link"] and session["adapter"]["mtu"] == 1400),
            "dns_route": bool(session["dns_route"] and session["dns_route"]["is_rogue"] and
                              session["adapter"] and session["adapter"]["dns_contains_profile_resolver"]),
            "dns_system": sample["dns_system_a"] > 0, "dns_tcp": sample["dns_tcp_a"] > 0,
            "egress_ipv4": session["egress"]["equals_profile_endpoint"] is True,
        }
        save()
        if not all(report["checks"].values()):
            raise RuntimeError("Failed checks: " + ", ".join(k for k, v in report["checks"].items() if not v))
    finally:
        disconnected = guest("disconnect")
        final = guest("status")
        report["disconnected"] = (disconnected["code"] == final["code"] == 0 and
                                  final["output"] == "stopped; persistent WFP block filters installed=0/4")
        save()
        if not report["disconnected"]:
            raise RuntimeError("Guest did not confirm disconnect and WFP cleanup")


if __name__ == "__main__":
    path = Path("/results/report.json")
    report = json.loads(path.read_text())
    def save():
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(report, indent=2) + "\n")
        os.replace(tmp, path)
    try:
        run(report, save)
        report.update(stage="finished", outcome="passed")
    except Exception as exc:
        report.update(outcome="failed", error=str(exc))
        raise
    finally:
        save()
