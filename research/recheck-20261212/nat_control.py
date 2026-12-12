"""Short no-VPN control on the TUN lab's existing internal NAT router."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
from statistics import median
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lab/tun_compare"))
import run
from audit import direction
from workload import RIGHT, HZ, NS, SIZE

# Keep the original three underlay namespaces. The router already forwards
# TCP/4433 and UDP/12000 to SERVER, and SNATs them to RIGHT.
SERVE = "from tun_compare import workload as w; w.RESOURCE=w.SERVER; w.TCP=4433; w.serve()"
CLIENT = "import json; from tun_compare import workload as w; w.RESOURCE=w.LEFT; w.SERVER=w.RIGHT; w.TCP=4433; "
SEED = 20261210  # 20261206 + 2 * index of the loss profile


def analyze(r):
    for step in ("start", "end"):
        run.check_shape(r[step], "loss", SEED)
    a = r["app"]
    up = a["upload"]
    down, sent = a["tcp_bytes_by_second"], up["bytes_by_second"]
    udp = a["udp_rtt_ns"]
    rtt = median(t for t in r["warm"] if t is not None) / 1e6
    if (r["profile"] != "loss" or not r["cleanup"] or not r["internal"] or
            not r["network"]["client"]["no_resource_route"] or
            a["nat_source"] != RIGHT or abs(rtt - 40) > 8 or
            len(down) != 60 or len(sent) != 60 or a["seconds"] != 60 or len(udp) != HZ * 60 or
            up["start_ns"] != a["start_ns"] or up["verified_blocks"] != a["upload_sent_blocks"] or
            not 0 < sum(sent) <= SIZE * up["verified_blocks"] or sum(down) <= 0):
        raise ValueError("invalid NAT run")
    return dict(download=sum(down)*8/60e6, upload=sum(sent)*8/60e6, rtt_ms=rtt,
                loss_pct=[direction(r, side)["pct"] for side in ("down", "up")],
                udp_on_time=sum(t is not None and t <= NS for t in udp), udp_sent=len(udp))


def collect(image, root):
    run.local_docker()
    run.ensure_subnets(run.PREFIX)
    project = "rogue-nat-control-" + secrets.token_hex(6)
    run.ensure_project_unused(project)
    image_id = run.cmd(["docker", "image", "inspect", "--format", "{{.Id}}", image])
    doc = run.topology("rogue_split", {"gateway": image_id}, root, root, root, root)
    doc["services"] = {k: doc["services"][k] for k in ("client", "router", "server")}
    doc["services"]["server"]["command"] = ["-c", SERVE]
    file = root / "compose.json"
    file.write_text(json.dumps(doc))
    compose = ["docker", "compose", "-p", project, "-f", str(file)]

    def link(role, *args):
        return json.loads(run.cmd([*compose, "exec", "-T", role, "python3", run.LINK, *args]))

    def app(expr):
        return json.loads(run.cmd([*compose, "exec", "-T", "--user", "65534:65534", "client",
                                   "python3", "-c", CLIENT + "print(json.dumps(" + expr + "))"], timeout=130))

    label = "label=com.docker.compose.project=" + project
    try:
        run.cmd([*compose, "up", "-d", "--no-build", "--pull", "never"], timeout=70)
        nets = run.cmd(["docker", "network", "ls", "-q", "--filter", label]).splitlines()
        if len(nets) != 2 or not all(n["Internal"] for n in json.loads(
                run.cmd(["docker", "network", "inspect", *nets]))):
            raise ValueError("expected internal lab networks")
        network = {k: link(k, "setup", k, "rogue") for k in ("router", "client", "server")}
        link("router", "shape", "20", "1", str(SEED))
        warm = app("w.ping(w.LEFT, w.RIGHT, 7)")
        report = dict(profile="loss", project=project, image=image_id, network=network, internal=True,
                      warm=warm, start=link("router", "stats"), utc=datetime.now(timezone.utc).isoformat(),
                      app=app("w.measure(60, True)"), end=link("router", "stats"))
    finally:
        run.cmd([*compose, "down", "--timeout", "1"], timeout=60)
        for obj in ("container", "network", "volume"):
            if run.cmd(["docker", obj, "ls", "-aq" if obj == "container" else "-q", "--filter", label]):
                raise RuntimeError("retained " + obj)
    report["cleanup"] = True
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--image", required=True, help="local gateway image with lab Python")
    args = parser.parse_args()
    with args.output.open("x", encoding="utf-8") as out, tempfile.TemporaryDirectory() as temp:
        data = collect(args.image, Path(temp))
        json.dump(data, out, indent=2)
        print(analyze(data))
