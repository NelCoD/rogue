"""Paired full / ru-direct or native / ru-direct tests on a disposable guest."""
import hashlib
import json
from pathlib import Path
import time

import machine
from media import iso


def compare(guest, report, stage):
    binary = Path("/bench/rate.exe")
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    report["rate_sha256"] = digest
    image = machine.MEDIA / "rate.iso"
    iso(image, "ROGUERATE", {"rate.exe": binary})
    machine.qmp("blockdev-change-medium", id="cd-identity", filename=str(image), format="raw")
    time.sleep(3)
    report["samples"] = []
    direct = report["target"] == "direct-rate"
    control = "native" if direct else "full"
    for i in range(report["rounds"]):
        modes = ("ru-direct", control) if i % 2 == 0 else (control, "ru-direct")
        for mode in modes:
            sample = dict(mode=mode, pair=i+1)
            report["samples"].append(sample)
            if mode == "native":
                stage(f"{i+1}-native-rate")
                if (guest("status")["output"] != "stopped; persistent WFP block filters installed=0/4" or
                        guest("ru-state") != report["before"] or guest("ru-echo")["code"]):
                    raise RuntimeError("Native path was not restored")
                measure(guest, sample, digest, direct)
                stage(f"{i+1}-native-done")
                time.sleep(1)
                continue
            stage(f"{i+1}-{mode}-connect")
            started = time.monotonic()
            pid = guest("bench-" + mode)
            try:
                ready = f"{mode} connected pid={pid}; persistent WFP block filters installed=4/4"
                while time.monotonic() - started < 140:
                    status = guest("status")["output"]
                    if status == ready:
                        break
                    if status.startswith("stopped;") and time.monotonic()-started > 3:
                        raise RuntimeError(f"Worker stopped: {guest('timing')}")
                    time.sleep(0.25)
                else:
                    raise RuntimeError(f"Connect timeout: {status}")
                sample["wall_s"] = round(time.monotonic()-started, 4)
                stage(f"{i+1}-{mode}-rate")
                if report.get("no_ru_routes"):
                    sample["routes"] = guest("ru-state")
                    state = sample["routes"]
                    # Windows also creates on-link broadcast entries. Compare
                    # the exact count with full after both samples in the pair.
                    if state["journal"] or not state["via_tun"] or state["count"] > report["before"]["count"] + 128:
                        raise RuntimeError(f"Unexpected route table: {state}")
                for cmd in (["echo", "ru-echo"] if mode == "ru-direct" else ["echo"]):
                    probe = guest(cmd)
                    if probe["code"]:
                        raise RuntimeError(f"Source or payload check failed: {cmd} {probe}")
                measure(guest, sample, digest, direct)
                if guest("status")["output"] != ready:
                    raise RuntimeError("Worker changed during rate measurement")
            finally:
                end = time.monotonic()
                stopped = guest("disconnect", 120)
                sample["disconnect_s"] = round(time.monotonic()-end, 4)
                if stopped["code"] or guest("status")["output"] != "stopped; persistent WFP block filters installed=0/4":
                    raise RuntimeError(f"Disconnect failed: {stopped}")
                # Read stderr after the worker closes the redirect, even if the probe failed.
                output = guest("timing")
                marks = [line.split() for line in output.splitlines() if line.startswith("connect_us ")]
                sample["timeline_us"] = [[name, int(t)] for _, name, t in marks]
                if not marks or marks[-1][1] != "connected":
                    raise RuntimeError(f"Missing final timing event: {output[-600:]}")
                sample["client_ms"] = int(marks[-1][2])/1000
            stage(f"{i+1}-{mode}-done")
            time.sleep(1)
        if not direct and report.get("no_ru_routes") and report["samples"][-1]["routes"] != report["samples"][-2]["routes"]:
            raise RuntimeError("Different routes for full and ru-direct")
    report["after"] = guest("ru-state")
    report["disconnected"] = report["after"] == report["before"]
    if not report["disconnected"]:
        raise RuntimeError("Routes not restored")


def measure(guest, sample, digest, direct):
    time.sleep(1)
    probe = guest("rate-direct" if direct else "rate", 90)
    if probe["sha256"].lower() != digest or probe["measurement"]["code"] != 0:
        raise RuntimeError(f"Rate check failed: {probe}")
    sample.update(json.loads(probe["measurement"]["output"]))
