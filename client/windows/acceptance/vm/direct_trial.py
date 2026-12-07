"""Two-uplink RU exception tests. The Russian address lives on the isolated router."""
import csv
from pathlib import Path
import shutil
import subprocess
import time

import machine


def wait_for(guest, state, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = guest("status")["output"]
        if status.startswith(state + " "):
            return status
        time.sleep(1)
    raise RuntimeError(f"Expected {state}, got {status}: {guest('error')}")


def outage(guest, checks, gateway):
    # Reject just the test gateway socket in the disposable router namespace.
    rule = """table inet qa_outage {
        chain forward {
            type filter hook forward priority -1; policy accept;
            ip daddr GATEWAY tcp dport 4433 reject with tcp reset
        }
    }"""
    before = guest("status")["output"]
    subprocess.run(["nft", "-f", "-"], input=rule.replace("GATEWAY", gateway), text=True, check=True)
    try:
        guest("direct-udp")
        wait_for(guest, "ru-direct retrying")
        checks["offline_direct"] = guest("ru-echo")["code"] == 0
        checks["offline_vpn"] = "failure" in guest("direct-udp")
        guest("canaries-new")
        time.sleep(6)
    finally:
        subprocess.run(["nft", "delete", "table", "inet", "qa_outage"], check=True)
    checks["resumed"] = wait_for(guest, "ru-direct connected") == before and guest("echo")["code"] == 0


def verify(guest, report, stage):
    gateway = "10.246.3.2" if report["target"] == "flows" else "10.77.0.2"
    checks = report["checks"]
    stage("direct-a")
    machine.capture("begin", "direct")
    try:
        for nic, hop in (("a", "192.168.201.1"), ("b", "192.168.202.1")):
            if nic == "b":
                stage("switch-to-b")
                guest("primary-b")
                time.sleep(3)
            deadline = time.monotonic() + 125
            while time.monotonic() < deadline:
                status = guest("status")["output"]
                if status.startswith("stopped;"):
                    raise RuntimeError(f"Worker stopped: {guest('worker-log')}")
                if status.startswith("ru-direct connected "):
                    state = guest("ru-state")
                    report[nic] = state
                    # Standalone acceptance supports both the previous ZIP and
                    # the userspace variant. A benchmark can require the latter.
                    no_routes = report.get("no_ru_routes") or state["via_tun"]
                    if state["hop"] == hop and state["journal"] != no_routes and state["via_tun"] == no_routes:
                        if no_routes:
                            checks["routes_" + nic] = state["count"] <= report["before"]["count"] + 128
                            if report.get("no_ru_routes"):
                                checks["routes_" + nic] &= state["count"] == report["samples"][0]["routes"]["count"]
                        break
                time.sleep(1)
            else:
                raise RuntimeError(f"Did not converge to {hop}")
            report["echo_" + nic] = guest("ru-echo")
            checks["direct_" + nic] = report["echo_" + nic]["code"] == 0
            checks["vpn_" + nic] = guest("echo")["code"] == 0
            guest("canaries-new")
            guest("ru-dns")
            time.sleep(5)
        stage("outage")
        outage(guest, checks, gateway)
        stage("crash")
        guest("kill-worker")
        time.sleep(2)
        checks["retained"] = guest("status")["output"] == "stopped; persistent WFP block filters installed=4/4"
        crashed = time.time()
        checks["closed"] = guest("ru-echo")["code"] != 0
        guest("canaries-new")
        time.sleep(6)
    finally:
        machine.capture("end", "direct")
        folder = machine.MEDIA / "captures/direct"
        shutil.copytree(folder, Path("/results/direct"))
    for nic in ("a", "b"):
        count = 0
        with (folder / (nic + ".tsv")).open() as f:
            for ts, v4, v6, tcp, src, dst in csv.reader(f, delimiter="\t"):
                if v4 == "77.88.8.8" and float(ts) < crashed and "53" not in (tcp, dst):
                    count += 1
                elif v4 == gateway and tcp == "4433":
                    continue
                elif v4 == "255.255.255.255" and (src, dst) == ("68", "67"):
                    continue
                else:
                    raise RuntimeError(f"Unexpected direct packet on {nic}: {v4 or v6} {tcp or dst}")
        log = (folder / (nic + ".log")).read_text().splitlines()
        checks["wire_" + nic] = count > 0 and "0 packets dropped by kernel" in log
    stage("recover")
    guest("connect-ru-direct")
    wait_for(guest, "ru-direct connected", 150)
    checks["recovered"] = guest("ru-echo")["code"] == guest("echo")["code"] == 0
    checks["no_stale_routes"] = guest("ru-state")["count"] == report["b"]["count"]
    for mode in ("split", "full"):
        stage("regression-" + mode)
        if guest("disconnect", 120)["code"] or guest("ru-state")["journal"]:
            raise RuntimeError("RU disconnect failed")
        guest("connect-" + mode)
        wait_for(guest, mode + " connected")
        checks[mode] = guest("echo")["code"] == 0
        if mode == "full":
            checks["full_no_bypass"] = guest("ru-echo")["code"] != 0
