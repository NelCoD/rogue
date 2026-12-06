"""Summarize saved benchmark reports without Docker, network or a live client."""
from collections import defaultdict
import json
from pathlib import Path
from statistics import median
import sys


def phases(sample):
    totals = defaultdict(int)
    previous = 0
    if not sample["timeline_us"]:
        raise ValueError("Empty startup timeline")
    for name, at in sample["timeline_us"]:
        if at < previous:
            raise ValueError("Non-monotonic startup timeline")
        totals[name] += at - previous
        previous = at
    if name != "connected" or previous != round(sample["client_ms"] * 1000):
        raise ValueError("Incomplete startup timeline")
    return {k: v / 1000 for k, v in totals.items()}


def summary(report):
    if report["outcome"] != "passed" or not report["disconnected"]:
        raise ValueError("Incomplete guest run")
    control = "native" if report.get("target") == "direct-rate" else "full"
    modes = (control, "ru-direct")
    rate = ("down_mbps", "up_mbps", "udp_median_ms", "udp_p95_ms")
    fields = ("client_ms", "wall_s", "disconnect_s", *rate)
    def metrics(mode):
        return rate if mode == "native" else fields
    runs = {mode: {} for mode in modes}
    for row in report["samples"]:
        pairs = runs[row["mode"]]
        if row["pair"] in pairs or any(row[k] <= 0 for k in metrics(row["mode"])):
            raise ValueError("Duplicate sample or invalid measurement")
        pairs[row["pair"]] = row
    result = {}
    for mode, pairs in runs.items():
        if set(pairs) != set(range(1, report["rounds"] + 1)):
            raise ValueError("Missing comparison pair")
        result[mode] = {k: round(median(s[k] for s in pairs.values()), 3) for k in metrics(mode)}
        if mode == "native":
            continue
        times = [phases(s) for s in pairs.values()]
        result[mode]["phase_median_ms"] = {
            k: round(median(t.get(k, 0) for t in times), 3) for k in dict.fromkeys(k for t in times for k in t)}
    result["paired_change_pct"] = {
        k: round(100 * median(runs["ru-direct"][i][k] / base[k] - 1
                              for i, base in runs[control].items()), 2) for k in metrics(control)}
    return result


if __name__ == "__main__":
    for name in sys.argv[1:]:
        print(name, json.dumps(summary(json.loads(Path(name).read_bytes())), indent=2))
