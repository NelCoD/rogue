"""Test the sources, build the Betty MSI and exercise it on ROGUE-QA."""
import argparse
from datetime import datetime, timezone
import os
import shutil
import sys
import uuid

import lab


def main(args):
    lab.require_local()
    root = lab.ROOT
    betty = root / "client/betty"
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
    output = root / "state/candidates" / build_id
    output.mkdir(parents=True)
    msi = output / "betty-x64.msi"
    qa = root / "tests/acceptance"
    lab.run(["go", "test", "-mod=readonly", "-count=1", "./..."], cwd=root / "journal", env=env)
    lab.run(["go", "test", "-mod=readonly", "-count=1", "./..."], cwd=root / "client/core", env=env)
    lab.run(["go", "test", "-mod=readonly", "-count=1", "./..."], cwd=betty / "service", env=env)
    pki = "rogue-win-pki:c64665a"
    lab.run([*lab.DOCKER, "run", "--rm", "--pull=never", "--network", "none", "--read-only",
             "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "--mount", f"type=bind,source={root / 'server'},target=/src,readonly", "--entrypoint",
             "python3", pki, "-B", "-m", "unittest", "discover", "-s", "/src", "-p", "test_provision.py"])
    image = args.gateway
    if args.server:
        image = "rogue-gateway-dev:" + build_id.lower()
        lab.run([sys.executable, root / "tests/gateway_image.py", "--base", "rogue-gateway-dev:current",
                 "--tag", image], env=env)
        lab.run([sys.executable, root / "tests/vps_server/gateway.py", "--image", image, "--pki-image", pki], env=env)
    lab.run([sys.executable, betty / "build_windows.py"], env=env)
    shutil.copyfile(root / "dist/betty-x64.msi", msi)
    lab.run([sys.executable, qa / "flows_qa.py", "--gateway", image,
             "--output", output / "linux.json"], env=env)
    lab.run([sys.executable, qa / "windows_qa.py", "--gateway", image, "--betty", msi,
             "--output", output / "windows.json"], env=env)
    print("Verified candidate:", msi)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    server = parser.add_mutually_exclusive_group()
    server.add_argument("--gateway", default="rogue-gateway-dev:go-lab", help="local Go gateway image")
    server.add_argument("--server", action="store_true", help="build Go server sources and run transport acceptance")
    main(parser.parse_args())
