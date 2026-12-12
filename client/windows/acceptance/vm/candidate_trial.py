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
        if op == "app-qa" and p.stdout.strip():
            reply = json.loads(p.stdout)
            raise RuntimeError(f"Windows GUI test: {reply.get('error', 'serial command failed')}")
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


def prepare(use_vps, flows=False):
    seed = Path("/disk/win11-verified")
    disk = machine.DISK
    shutil.copytree(seed / "clean", disk / "current")
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b",
                    str(seed / "base.qcow2"), str(disk / "trial.qcow2")], check=True)
    files = {"release.zip": Path("/candidate.zip")}
    if flows:
        if Path("/setup.exe").is_file():
            files["setup.exe"] = Path("/setup.exe")
        (machine.MEDIA / "windows11.iso").symlink_to("/input/windows11.iso")
        files.update({"app-qa.cs": Path("/lab/app-qa.cs"), "flow-test.exe": Path("/probe/flow-test.exe")})
        credentials = ("ca.crt", "foreign-ca.crt", "peer.crt", "peer.key", "profile.json", "wrong-name.json", "foreign-ca.json")
        iso(machine.MEDIA / "identity.iso", "ROGUEPEER", {name: Path("/probe", name) for name in credentials})
    else:
        files["live-baseline.ps1"] = Path("/live-baseline.ps1")
    iso(machine.MEDIA / "package.iso", "ROGUEPKG", files)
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


def load_profile(use_vps, flows=False):
    if not use_vps:
        image = str(machine.MEDIA / "identity.iso") if flows else "/lab-peer.iso"
        machine.qmp("blockdev-change-medium", id="cd-identity", filename=image, format="raw")
        try:
            time.sleep(3)
            if flows:
                for name in ("wrong-name", "foreign-ca"):
                    bad = guest("import-" + name)
                    if bad["import"]["code"] or bad["source_key_exists"]:
                        raise RuntimeError("Invalid test profile setup")
                    rejected = guest("reject-profile", 35)
                    if (not rejected["code"] or "certificate verification failed" not in rejected["output"]
                            or not guest("status")["output"].startswith("stopped;")):
                        raise RuntimeError(f"Expected certificate rejection for {name}: {rejected}")
                    if guest("disconnect")["code"]:
                        raise RuntimeError("Could not clear failed admission")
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
    flows = report["target"] == "flows"
    direct = report["target"] in ("ru-direct", "benchmark", "direct-rate", "flows")
    prepare(use_vps, flows)
    if direct:
        refresh_console()
        if flows:
            # The router normally allows only the VPN uplink. The EXE test
            # also needs a physical path to the same isolated echo service.
            for protocol in ("tcp", "udp"):
                subprocess.run(["nft", "add", "rule", "inet", "labvm", "forward",
                                "iifname", "{", "tap-a", ",", "tap-b", "}", "oifname", "eth0",
                                "ip", "daddr", "10.246.3.10", protocol, "dport", "16000", "accept"], check=True)
        # The container is attached only to the internal test network.
        subprocess.run(["ip", "addr", "add", "77.88.8.8/32", "dev", "lo"], check=True)
        if report["target"] == "direct-rate":
            subprocess.Popen([sys.executable, "/lab/rate_server.py", "direct"])
        if report.get("verify_after"):
            for ip in ("2.16.20.1", "2.59.48.1", "5.28.16.1", "5.32.144.1", "217.199.254.1", "2.16.22.1"):
                subprocess.run(["ip", "addr", "add", ip + "/32", "dev", "lo"], check=True)
        # UDP must reply from the target address, not the primary TAP address.
        subprocess.Popen([sys.executable, "/direct-echo.py", "serve"], stdout=subprocess.DEVNULL,
                         env=dict(os.environ, ROGUE_ECHO_BIND="77.88.8.8"))
    stage("boot")
    run_machine("launch", "trial")
    info = wait_guest()
    if info["installed"] or not info["setup_finished"] or not info["secure_boot"]:
        raise RuntimeError("Expected the clean Windows snapshot with Secure Boot")
    report["windows_build"] = info["build"]
    stage("install")
    installed = guest("install", 120)
    if report.get("installer_sha256") and installed.get("installer", "").lower() != report["installer_sha256"]:
        raise RuntimeError("Unexpected Windows installer")
    with zipfile.ZipFile("/candidate.zip") as package:
        hashes = {name: hashlib.sha256(package.read(name)).hexdigest()
                  for name in ("rogue.exe", "echo-check.exe", "rogue-guard.dll", "wintun.dll")}
    if (installed["setup"]["code"] or installed["zip"].lower() != report["zip_sha256"] or
            installed["exe"].lower() != hashes["rogue.exe"]):
        raise RuntimeError("Installation or guest archive verification failed")
    stage("import")
    load_profile(use_vps, flows)
    if flows:
        report["certificate_rejections"] = ["wrong-name", "foreign-ca"]
        stage("gui")
        report["app"] = guest("app-qa", 350)
        app = report["app"]
        save()
        if report.get("installer_sha256") and "GUI profiles switched" not in app["gui"]["output"]:
            raise RuntimeError("GUI did not switch saved profiles")
        if (app["tests"]["code"] or app["tests"]["output"].count("--- PASS: Test") != 4 or
                app.get("sha256", "").lower() != report["test_binary"]):
            raise RuntimeError("DPAPI, status or test binary verification failed")
        gui_ok = (app["gui"]["code"] == 0 and "GUI checked all 15" in app["gui"]["output"] and
                  all(f"GUI {mode} connected 4/4, echo verified, stopped 0/4" in app["gui"]["output"]
                      for mode in ("full", "ru-direct")))
        if not gui_ok and guest("disconnect")["code"]:
            raise RuntimeError("Could not stop worker after GUI test failure")
    if direct:
        guest("primary-a")
        report["before"] = guest("ru-state")
        report["control"] = guest("ru-echo")
        if report["control"]["code"]:
            raise RuntimeError(f"Direct echo control failed: {report['control']}")
        if report.get("verify_after"):
            report["batch_control"] = guest("batch-check")
            if len(report["batch_control"]) != 6 or not all(report["batch_control"].values()):
                raise RuntimeError("Invalid controls for grouped filters")
    if report["target"] in ("benchmark", "direct-rate"):
        from benchmark_trial import compare
        compare(guest, report, stage)
        if not report.get("verify_after"):
            return
    stage("connect")
    try:
        start = time.monotonic()
        mode = "ru-direct" if direct else "full"
        guest("connect-" + mode)
        while time.monotonic() - start < 150:
            status = guest("status")
            if not status["code"] and re.fullmatch(mode + r" connected pid=\d+; persistent WFP block filters installed=4/4", status["output"]):
                break
            if direct and status["output"].startswith("stopped;") and time.monotonic()-start > 3:
                raise RuntimeError(f"RU worker stopped: {guest('worker-log')}")
            time.sleep(1)
        else:
            raise RuntimeError(f"Gateway admission timed out. Last client status: {status['output']}")
        report["connected_after_s"] = round(time.monotonic() - start, 3)
        stage("verify")
        if not use_vps:
            echo = guest("echo")
            dns = {op: guest(op) for op in ("dns-udp", "dns-tcp")}
            report["observation"] = {"echo": echo, **dns}
            resource = "10.246.3.10" if flows else "10.77.0.10"
            report["checks"] = {"echo": echo["code"] == 0,
                                **{op: resource in (v.get("addresses") or []) for op, v in dns.items()}}
            if flows:
                report["checks"]["gui"] = gui_ok
                pid = int(re.search(r"pid=(\d+)", status["output"])[1])
                sockets = guest("owner")
                if isinstance(sockets, dict):
                    sockets = [sockets]
                report["gateway_connections"] = sum(s["OwningProcess"] == pid and s["State"] in (5, "Established")
                                                    for s in sockets or [])
                report["checks"]["dedicated_udp"] = 2 <= report["gateway_connections"] <= 3
            if direct:
                if report.get("verify_after"):
                    report["batch_probes"] = guest("batch-check")
                    expected = dict(report["batch_control"])
                    expected["2.16.22.1"] = False
                    report["checks"]["exact_ranges"] = report["batch_probes"] == expected
                from direct_trial import verify
                verify(guest, report, stage)
            if not all(report["checks"].values()):
                raise RuntimeError("Failed checks: " + ", ".join(k for k, v in report["checks"].items() if not v))
            return
        sample = guest("live-check", 90)
        session = sample["session"]
        report["observation"] = sample
        report["checks"] = {
            "candidate": session["zip_sha256"] == report["zip_sha256"] and
                         all(session["installed_sha256"].get(k) == v for k, v in hashes.items()),
            "same_worker": status["output"] == session["status_before"] == session["status_after"],
            # The sample precedes DNS and HTTPS. UDP and parallel TCP open on demand.
            "vps_socket": 1 <= session["established_gateway_tcp_for_worker"] <= 3,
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
        disconnected = guest("disconnect", 120)
        final = guest("status")
        report["disconnected"] = (disconnected["code"] == final["code"] == 0 and
                                  final["output"] == "stopped; persistent WFP block filters installed=0/4")
        if direct:
            report["after"] = guest("ru-state")
            if report["after"]["journal"] or report["after"]["count"] != report["before"]["count"]:
                report["disconnected"] = False
        save()
        if not report["disconnected"]:
            raise RuntimeError("Guest did not confirm disconnect and WFP cleanup")
        if flows and report.get("check_journal") and sys.exc_info()[0] is None:
            summary = guest("client-journal")
            counts = {item["Name"]: item["Count"] for item in summary["events"]}
            summary["events"] = counts
            report["client_journal"] = summary
            required = ("connection_lost", "reconnecting", "reconnected", "network_changed", "udp_connected")
            report["checks"]["client_journal"] = (
                all(counts.get(event) for event in required) and summary["rejected"] == 2
                and summary["hashes"] == [hashes["rogue.exe"]]
                and set(summary["admitted"]) == {"split", "full", "ru-direct"}
                and all(summary[key] > 0 for key in ("offline", "direct", "vpn"))
                and summary["final"] == "cleanup_completed")
            save()
            if not report["checks"]["client_journal"]:
                raise RuntimeError("Incomplete client journal")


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
