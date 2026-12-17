"""Recompute the per-attempt table offline. Input contains no access data."""
import json
from math import ceil
from pathlib import Path
import sys


def row(index, trial, size):
    files = trial["Files"]
    ok = [f for f in files if f["Hash"] and f["N"] == size and not f["Failure"]]
    wire = total = None
    if len(ok) == len(files) == 2:
        span = max(f["LastMS"] for f in ok) - min(f["FirstMS"] for f in ok)
        kbits = sum(f["N"] for f in ok) * 8 / 1000
        if span > 0:
            wire = kbits / span
        if trial["BulkMS"] > 0:
            total = kbits / trial["BulkMS"]
    rtt = sorted(trial["RTT"] or ())
    p95 = rtt[ceil(.95 * len(rtt)) - 1] / 1000 if rtt else None

    def fmt(value):
        return "-" if value is None else f"{value:.1f}"

    return [index, trial["Mode"], trial["SSH"].get("ssh", "-"),
            trial["SSH"].get("ssh-udp", "-"), trial["ReadyMS"] or "-",
            trial["UDPReadyMS"] or "-", trial["Exit"] or "-", trial["DNS"] or "-",
            f"{len(ok)}/{len(files)}" if trial["BulkMS"] else "-",
            fmt(wire), fmt(total), f"{len(rtt)}/{trial['Sent']}" if trial["Sent"] else "-",
            fmt(p95), trial["Fault"] or trial.get("After", "-")]


def main(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    for name in ("pilot", "comparison"):
        series = data[name]
        print(name, series["id"], series["duration_ms"], "ms")
        print("# mode SSH SSH-UDP Rogue UDP exit DNS SHA256 payload_Mbps total_Mbps echo p95_ms result")
        for idx, trial in enumerate(series["trials"], 1):
            print(*row(idx, trial, data["file_bytes"]))
        print("drop", series["drop"]["Fault"], "reconnect", *series["reconnect"])
        print("revoked", series["revoked-ssh"], series["revoked-direct"], series.get("revoked-mtls", "-"))
        print("cleanup", series["cleanup"])


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("edis-2026-12-17.json"))
