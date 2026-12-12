"""Recheck the December 12 captures and compute comparisons offline."""
import hashlib
import json
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "lab"
sys.path.insert(0, str(LAB / "tun_compare"))
import duplex
from compare import COMMON
from flow_audit import unique_projects
from observer_validation import PLAN, evaluate
import nat_control
import real_apps
from report_store import read_report
from run import validate
from traffic_detection import site


def require(condition, label):
    if not condition:
        raise ValueError(label)


def build(r):
    return r["binary_sha256"], r["go_gateway"]["binary"]


def alternate_subnet(paths, reports):
    # The long runs used 10.244 while the old VM occupied 10.246.
    # Replay with the same addresses, including the NAT and TUN route checks.
    with tempfile.TemporaryDirectory() as tmp:
        clone = Path(tmp) / "lab"
        shutil.copytree(LAB, clone, ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("run.py", "link.py", "workload.py"):
            rel = "lab/tun_compare/" + name
            path = Path(tmp) / rel
            data = path.read_bytes().replace(b"10.246", b"10.244").replace(b"\r\n", b"\n")
            hashes = {hashlib.sha256(raw).hexdigest() for raw in (data, data.replace(b"\n", b"\r\n"))}
            require(all(r["sources"][rel] in hashes for r in reports), rel)
            path.write_bytes(data)
        return json.loads(subprocess.check_output([
            sys.executable, clone / "tun_compare/duplex.py", "--partial", "--json", *paths
        ]))


def measurements(report, row=None):
    if row is None:
        row, = duplex.detail(report, allow_single=True)
    p, = report["projects"]
    relay = p["relay_stats"]
    return dict(row, retrans=relay["main_retrans"], segments=relay["main_segments"],
                expired=relay["expired_batches"], dropped=relay["dropped_batches"],
                queues=p["queue_full"], seed=report["seed"],
                first_ms=p["sessions"][0]["metrics"]["tcp_first_ms"])


def check_speed(folder, current, previous):
    profiles = {"clean": 60, "delay": 300, "loss": 300}
    files = [folder / "speed" / (p + ".json") for p in profiles]
    reports = list(map(read_report, files))
    rows = alternate_subnet(files, reports)
    sustained = {}
    for profile, r, row in zip(profiles, reports, rows, strict=True):
        old = read_report(HERE.parent / "tun-flow-20261207" / (profile + ".json"))
        keys = ("docker", "go", "duplex", "seed", "http2", "flow_read", "shape_before", "seconds")
        require(all(r[k] == old[k] for k in keys) and build(r) == current and
                not r["observe"] and r["go_gateway"]["mode"] == "adaptive" and
                r["only"] == "rogue_split" and r["sources"] == reports[0]["sources"] and
                row["profile"] == profile and row["seconds"] == profiles[profile], profile)
        sustained[profile] = dict(before=measurements(old), after=measurements(r, row))
    pairs = []
    for seed in range(20261206, 20261209):
        pair = {}
        order = ("after", "before") if seed == 20261207 else ("before", "after")
        for arm in order:
            expected = previous if arm == "before" else current
            r = read_report(folder / "pairs" / f"{arm}-{seed}.json")
            require(build(r) == expected and r["seed"] == seed and r["seconds"] == 60 and
                    r["network_profile"] == "clean" and r["only"] == "rogue_split" and
                    r["duplex"] and not r["observe"] and r["go_gateway"]["mode"] == "adaptive",
                    (arm, seed))
            if not pair:
                ref = r
            else:
                keys = ("go", "docker", "http2", "flow_read", "shape_before")
                require(all(r[k] == ref[k] for k in keys) and
                        r["projects"][0]["sessions"][0]["utc"] > ref["projects"][0]["sessions"][0]["utc"] and
                        all(r["sources"][k] == ref["sources"][k] for k in COMMON), seed)
            pair[arm] = measurements(r)
            reports.append(r)
        pairs.append(pair)
    unique_projects(reports)
    metrics = ("download", "upload", "cpu_ms_per_mib", "p95_ms", "retrans")
    delta = {m: median(p["after"][m] - p["before"][m] for p in pairs) for m in metrics}
    return dict(sustained=sustained, pairs=pairs, median_paired_delta=delta)


def observations(folder, current):
    reference = HERE.parent / "observer-validation-20261207" / "holdout"
    new = evaluate(folder / "holdout")
    old = evaluate(reference)
    test = read_report(folder / "holdout/rpc.json")
    require(test["scenario_binary"] == read_report(reference / "rpc.json")["scenario_binary"],
            "changed scenario binary")
    again = {}
    for case in ("voice", "idle"):
        first = read_report(folder / "holdout" / (case + ".json"))
        r = read_report(folder / "repeat" / (case + ".json"))
        validate(r)
        require(r["status"] == "pass" and build(r) == current and r["scenario"] == case and
                r["seed"] == PLAN[case] and r["sources"] == first["sources"] and
                r["projects"][0]["project"] != first["projects"][0]["project"], case)
        again[case] = {k: v["verdict"] for k, v in r["projects"][0]["endpoint_detection"].items()}
    cases = ("curl-8", "curl-64", "curl-110")
    apps = real_apps.replay(folder / "apps", cases)
    app = read_report(folder / "apps/curl-8.json")
    require((app["client_sha256"], app["gateway"]["binary"]) == current, "curl build")
    sites = {}
    for mode in ("direct", "nat", "rogue_split"):
        pair = {}
        for arm, path in (("before", HERE.parent / "site-observer-20261207/holdout"),
                          ("after", folder / "site")):
            r = read_report(path / (mode + ".json"))
            require(r["run"]["mode"] == mode and r["seed"] == 73200, mode)
            if arm == "after":
                require((r["client_sha256"], r["gateway"]["binary"]) == current, "site build")
            result = site.validate(r)
            pair[arm] = dict(app_minus_tcp_ms={
                p: stats["app_minus_tcp"]["paired"]["median_ms"] for p, stats in result["site"].items()
            }, browser=result["browser"], passive=result["passive"]["verdict"])
        sites[mode] = pair
    return dict(before=old, after=new, repeats=again, curl=apps, site=sites)


def replay(folder):
    previous = build(read_report(HERE.parent / "observer-validation-20261207/holdout/rpc.json"))
    current = build(read_report(folder / "holdout/rpc.json"))
    checks = {}
    for name in ("flows", "windows"):
        r = read_report(folder / (name + ".json"))
        require(r["status"] == "pass" and r["cleanup"] and r["server"] == current[1], name)
        if name == "flows":
            require(r["client"] == current[0], "TUN client")
            require(all(e["level"] == "INFO" for e in r["gateway_events"]), "gateway events")
            checks["tcp_peak"] = r["gateway_events"][-1]["totals"]["tcp_peak"]
            require(checks["tcp_peak"] == 256, "flow capacity")
        else:
            require(r["journal_match"]["builds_match"] and r["guest"]["secure_boot"]
                    and r["tcp"] == 2 and r["udp"] == 5 and r["guest"]["test"]["code"] == 0
                    and r["guest"]["msi_sha256"].lower() == r["msi_sha256"], "MSI")
            checks[name] = {k: r[k] for k in ("msi_sha256", "tcp", "udp", "journal_match")}
    return dict(previous_pair_build=previous, current_build=current, checks=checks,
                speed=check_speed(folder, current, previous), observer=observations(folder, current),
                nat_loss=nat_control.analyze(read_report(folder / "nat-loss.json")))


if __name__ == "__main__":
    print(json.dumps(replay(HERE), indent=2, allow_nan=False))
