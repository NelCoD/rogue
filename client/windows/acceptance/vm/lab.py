"""Drive the isolated local Docker Desktop project from a Windows checkout."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
STATE = ROOT/"state"/"windows-vm"
DOCKER = ["docker", "--context", "desktop-linux"]
COMPOSE = [*DOCKER, "compose", "-f", str(HERE/"compose.yaml")]
VM = os.environ.get("ROGUE_VM_SERVICE","vm")
if VM not in ("vm","standby"):
    raise ValueError("Unknown laboratory VM service")


def run(args, **kw):
    return subprocess.run([str(x) for x in args],check=True,**kw)


def machine(*args, **kw):
    return run([*COMPOSE,"exec","-T",VM,"python3","/lab/machine.py",*args],**kw)


def require_local():
    endpoint = run([*DOCKER,"context","inspect","desktop-linux","--format","{{.Endpoints.docker.Host}}"],
                   capture_output=True,text=True).stdout.strip()
    if sys.platform != "win32" or endpoint != "npipe:////./pipe/dockerDesktopLinuxEngine":
        raise RuntimeError("Use the local Windows Docker Desktop Linux engine")


def monitor(name, args=None):
    return json.loads(machine("monitor",name,json.dumps(args or {}),capture_output=True).stdout)


def peer_media():
    run([*COMPOSE,"exec","-T","issuer","python3","/lab/media.py","peer"])
    run([*COMPOSE,"cp","issuer:/tmp/identity.iso",str(STATE/"identity.next.iso")])
    os.replace(STATE/"identity.next.iso", STATE/"identity.iso")


def prepare():
    STATE.mkdir(parents=True, exist_ok=True)
    run([*COMPOSE,"up","-d","--wait","--wait-timeout","90"])
    for name in ("canaries.ps1","snapshot.ps1"):
        shutil.copyfile(HERE.parent/name,STATE/name)
    shutil.copyfile(ROOT/"dist"/"rogue-vpn-windows-x64.zip",STATE/"release.zip")
    run([*COMPOSE,"exec","-T","vm","python3","/lab/media.py","setup"])
    peer_media()


def client(args):
    if args.cmd == "prepare":
        prepare()
    elif args.cmd == "image":
        cid=run([*COMPOSE,"ps","-q","vm"],capture_output=True,text=True).stdout.strip()
        if not cid:
            raise RuntimeError("Run prepare first")
        run([*DOCKER,"run","--pull=never","--rm","--network","none","--read-only","--cap-drop","ALL",
             "--security-opt","no-new-privileges","--tmpfs","/tmp:size=128m","--volumes-from",cid+":ro",
             "--mount","type=volume,source=rogue-winvm-lab_disk,target=/disk","--entrypoint","python3",
             "rogue-winvm-offline:local","/lab/offline.py"])
    elif args.cmd == "boot":
        machine("launch",args.mode)
    elif args.cmd in ("snapshot","restore"):
        machine(args.cmd)
    elif args.cmd == "guest":
        machine("guest",args.op,"--timeout",str(args.timeout))
    elif args.cmd == "capture":
        machine("capture",args.direction,args.name)
    elif args.cmd == "screen":
        filename = "console.png" if VM == "vm" else "standby-console.png"
        monitor("screendump",{"filename":"/media/lab/"+filename,"format":"png"})
        print(STATE/filename)
    elif args.cmd == "key":
        monitor("send-key",{"keys":[{"type":"qcode","data":key} for key in args.keys]})
    elif args.cmd == "link":
        monitor("set_link",{"name":"nic-"+args.nic,"up":args.state=="up"})
    elif args.cmd == "wake":
        if monitor("query-status")["status"] != "suspended":
            raise RuntimeError("The guest has not entered ACPI sleep")
        monitor("system_wakeup")
    elif args.cmd == "status":
        print(json.dumps(monitor("query-status")))
    elif args.cmd == "inventory":
        disk = next(d["inserted"]["image"] for d in monitor("query-block") if d["device"]=="os")
        print(json.dumps({
            "utc":datetime.now(timezone.utc).isoformat(), "status":monitor("query-status"),
            "qemu":monitor("query-version")["qemu"], "kvm":monitor("query-kvm"),
            "vcpu":len(monitor("query-cpus-fast")), "ram":monitor("query-memory-size-summary"),
            "tpm":monitor("query-tpm"), "format":disk["format"],"disk_bytes":disk["virtual-size"],
            "nics":{name:monitor("qom-get",{"path":"/machine/peripheral/nic-"+name,"property":"mac"})
                    for name in ("a","b")},
        },indent=2))
    elif args.cmd == "tray":
        if args.action == "eject":
            monitor("blockdev-open-tray",{"id":"cd-identity","force":True})
            monitor("blockdev-remove-medium",{"id":"cd-identity"})
        else:
            monitor("blockdev-change-medium",{"id":"cd-identity","filename":"/media/lab/identity.iso","format":"raw"})
        print(json.dumps(monitor("query-block")))
    elif args.cmd == "gateway":
        if args.action in ("revoke","rotate"):
            run([*COMPOSE,"exec","-T","issuer","sh","/lab/issuer.sh",args.action])
            if args.action == "rotate":
                peer_media()
            run([*COMPOSE,"restart","--timeout","2","gateway"])
        elif args.action == "stop":
            run([*COMPOSE,"stop","--timeout","2","gateway"])
        else:
            run([*COMPOSE,"start","gateway"])
    elif args.cmd == "vnc":
        import socket
        import threading
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",args.port))
            listener.listen(1)
            print(f"VNC console 127.0.0.1:{listener.getsockname()[1]} (one local viewer)",flush=True)
            conn, _ = listener.accept()
            with conn, subprocess.Popen([*COMPOSE,"exec","-T",VM,"socat","STDIO","UNIX-CONNECT:/run/rogue-vm/vnc"],
                                        stdin=subprocess.PIPE,stdout=subprocess.PIPE,bufsize=0) as proc:
                def upload():
                    try:
                        while data := conn.recv(65536):
                            proc.stdin.write(data)
                    except (OSError,ValueError):
                        pass
                    finally:
                        proc.stdin.close()
                threading.Thread(target=upload,daemon=True).start()
                try:
                    while data := proc.stdout.read(65536):
                        conn.sendall(data)
                finally:
                    proc.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="cmd",required=True)
    for cmd in ("prepare","image","snapshot","restore","wake","status","screen","inventory"):
        subs.add_parser(cmd)
    subs.add_parser("boot").add_argument("mode",choices=["firmware","install","finish","setup-disk","base","trial","trial-tools","trial-display","trial-smm","trial-s3"])
    subs.add_parser("key").add_argument("keys",nargs="+")
    subs.add_parser("tray").add_argument("action",choices=["eject","load"])
    subs.add_parser("gateway").add_argument("action",choices=["start","stop","rotate","revoke"])
    subs.add_parser("vnc").add_argument("--port",default=5909,type=int)
    guest = subs.add_parser("guest")
    guest.add_argument("op")
    guest.add_argument("--timeout",type=int,default=90)
    cap = subs.add_parser("capture")
    cap.add_argument("direction",choices=["begin","end"])
    cap.add_argument("name")
    link = subs.add_parser("link")
    link.add_argument("nic",choices=["a","b"])
    link.add_argument("state",choices=["up","down"])
    args = parser.parse_args()
    require_local()
    client(args)


if __name__ == "__main__":
    main()
