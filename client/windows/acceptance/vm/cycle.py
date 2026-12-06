"""Test the sources, build one Windows ZIP and exercise that ZIP on ROGUE-QA."""
import argparse
from datetime import datetime, timezone
import os
import sys
import uuid

import lab


def main(args):
    lab.require_local()
    root = lab.ROOT
    windows = root / "client/windows"
    tools = root / "state/build-tools"
    env = os.environ.copy()
    zig = tools / "zig-x86_64-windows-0.15.2"
    if (zig / "zig.exe").is_file():
        env["PATH"] = str(zig) + os.pathsep + env["PATH"]
    env.update(GOCACHE=str(root / "state/acceptance-go-cache"), GOWORK="off",
               ZIG_GLOBAL_CACHE_DIR=str(tools / "zig-cache"), DOCKER_CONTEXT="desktop-linux")
    wintun = tools / "wintun-0.14.1.zip"
    if not wintun.is_file():
        raise FileNotFoundError(f"Place the official Wintun 0.14.1 archive at {wintun}")
    build_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    archive = root / "state/candidates" / build_id / "rogue-vpn-windows-x64.zip"
    lab.run(["go", "test", "-mod=readonly", "-count=1", "./..."], cwd=windows, env=env)
    lab.run([sys.executable, "-m", "unittest", "discover", "-s", windows / "acceptance", "-p", "test_audit.py"])
    pki = "rogue-win-pki:c64665a"
    lab.run([*lab.DOCKER, "run", "--rm", "--pull=never", "--network", "none", "--read-only",
             "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "--mount", f"type=bind,source={root / 'server'},target=/src,readonly", "--entrypoint",
             "python3", pki, "-B", "-m", "unittest", "discover", "-s", "/src"])
    if args.server:
        image = "rogue-gateway-dev:" + build_id.lower()
        lab.run([*lab.DOCKER, "build", "-t", image, root / "server"])
        lab.run([sys.executable, windows / "acceptance/gateway.py", "--image", image, "--pki-image", pki], env=env)
    lab.run([sys.executable, windows / "build.py", "--wintun", wintun, "--output", archive], env=env)
    lab.run([sys.executable, lab.HERE / "candidate.py", "isolated", "--archive", archive])
    if args.vps:
        lab.run([sys.executable, lab.HERE / "candidate.py", "vps", "--archive", archive])
    print("Verified candidate:", archive)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vps", action="store_true", help="also check the deployed gateway")
    parser.add_argument("--server", action="store_true", help="build server sources and run transport acceptance")
    main(parser.parse_args())
