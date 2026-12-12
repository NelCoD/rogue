"""Serial console and WinPE refresh for a disposable Windows overlay."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import machine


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
