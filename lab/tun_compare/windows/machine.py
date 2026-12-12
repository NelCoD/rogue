"""Local QEMU console, cold snapshot, and two pre-NAT capture points (run in vm)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time

PV_FIRMWARE = Path("/usr/share/edk2/ovmf/OVMF.qemuvars.fd")
DISK = Path("/disk/kvm-win11") if PV_FIRMWARE.is_file() else Path("/disk")
if PV_FIRMWARE.is_file() and Path("/disk/win11-verified/base.qcow2").is_file():
    DISK=Path("/disk/win11-verified")
if os.environ.get("ROGUE_DISPOSABLE_TRIAL") == "1":
    DISK = Path("/scratch/win11-verified")
DISK.mkdir(parents=True, exist_ok=True)
MEDIA = Path("/media/lab")
RUN = Path("/run/rogue-vm")
RUN.mkdir(exist_ok=True)
SOCKET = RUN / "qmp"
CARDS = {"a": "52:54:00:52:01:0a", "b": "52:54:00:52:01:0b"}
ISO_SHA = "bc3f24086ebadc94489066b5ad78089e2cf5c3491e90e790bb81a2b199c10e38"


def qmp(command, **arguments):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(8)
        sock.connect(str(SOCKET))
        with sock.makefile("rwb", buffering=0) as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise RuntimeError("Missing QMP greeting")
            for name, args in [("qmp_capabilities", {}), (command, arguments)]:
                stream.write(json.dumps({"execute": name, "arguments": args}).encode() + b"\n")
                while True:
                    msg = json.loads(stream.readline())
                    if "error" in msg:
                        raise RuntimeError(msg["error"])
                    if "return" in msg:
                        break
            return msg["return"]


def check_stopped():
    if SOCKET.exists():
        try:
            qmp("query-status")
        except (ConnectionRefusedError, FileNotFoundError):
            return
        raise RuntimeError("Shut down the guest before changing its disk or firmware")


def launch(mode):
    check_stopped()
    standby_copy = os.environ.get("ROGUE_STANDBY_COPY") == "1"
    if standby_copy and (mode != "trial-smm" or not (DISK/"smm-trial.qcow2").exists()):
        raise RuntimeError("Start the display-equipped trial to create the clean SMM seed first")
    if mode == "finish" and DISK.name != "win11-verified":
        raise RuntimeError("The offline guest disk is not ready")
    if mode == "install" and DISK.name == "win11-verified":
        raise RuntimeError("Use finish to complete the offline installation")
    from_dvd = mode in ("install","finish","trial-tools")
    if from_dvd:
        with (MEDIA/"windows11.iso").open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != ISO_SHA:
                raise ValueError("Unexpected Windows Evaluation ISO digest")
    trial = mode in ("trial","trial-display","trial-smm","trial-s3")
    installed = trial or mode in ("base", "setup-disk","finish","trial-tools")
    disk = DISK / ("trial.qcow2" if trial or mode=="trial-tools" else "base.qcow2")
    previous = {"finish":"applied.qcow2", "setup-disk":"before-first-boot.qcow2"}.get(mode)
    if mode == "trial-tools":
        previous = f"trial-before-tools-{time.time_ns()}.qcow2"
    # Fork the display-equipped guest before either test changes its disk or TPM.
    new_smm = not standby_copy and mode in ("trial-display","trial-smm") and not (DISK/"smm-trial.qcow2").exists()
    if new_smm:
        previous = f"before-smm-{time.time_ns()}.qcow2"
    if previous and DISK.name=="win11-verified" and not (DISK/previous).exists() and (trial or mode=="trial-tools" or not (DISK/"clean").exists()):
        disk.rename(DISK/previous)
        try:
            subprocess.run(["qemu-img","create","-f","qcow2","-F","qcow2","-b",
                            str(DISK/previous),str(disk)],check=True)
        except Exception:
            if not disk.exists():
                (DISK/previous).rename(disk)
            raise
    if new_smm:
        subprocess.run(["qemu-img","create","-f","qcow2","-F","qcow2","-b",
                        str(DISK/previous),str(DISK/"smm-trial.qcow2")],check=True)
        shutil.copytree(DISK/"current"/"tpm", DISK/"smm-state"/"tpm")
    if mode == "trial-smm":
        disk=DISK/"smm-trial.qcow2"
        if standby_copy:
            private = Path("/standby/smm-trial.qcow2")
            if not private.exists():
                shutil.copytree(DISK/"smm-state"/"tpm", Path("/standby/smm-state/tpm"))
                shutil.copyfile(disk, private)
            disk=private
    if mode == "firmware":
        disk = DISK / "firmware-check.qcow2"
    if not disk.exists():
        if installed:
            raise RuntimeError(f"Missing {disk}")
        subprocess.run(["qemu-img", "create", "-f", "qcow2", str(disk),
                        "1G" if mode == "firmware" else "80G"], check=True)
    if mode in ("base","install","setup-disk","finish") and (DISK / "clean").exists():
        raise RuntimeError("Use trial to keep the clean base immutable")
    state = DISK / ("secure-firmware-check" if mode == "firmware" else "current")
    if mode == "trial-smm":
        state=(Path("/standby") if standby_copy else DISK)/"smm-state"
        if not state.exists():
            state.mkdir()
            shutil.copytree(DISK/"current"/"tpm",state/"tpm")
    state.mkdir(exist_ok=True)
    (state / "tpm").mkdir(exist_ok=True)
    if mode == "trial-smm":
        vars_file=state/"vars.fd"
        if not vars_file.exists():
            shutil.copyfile(PV_FIRMWARE.with_name("OVMF_VARS.secboot.fd"),vars_file)
        firmware=["-machine","q35,smm=on","-accel","tcg,thread=multi","-cpu","max,svm=off",
                  "-global","driver=cfi.pflash01,property=secure,value=on",
                  "-drive","if=pflash,unit=0,format=raw,readonly=on,file="+str(PV_FIRMWARE.with_name("OVMF_CODE.secboot.fd")),
                  "-drive","if=pflash,unit=1,format=raw,file="+str(vars_file)]
    elif mode == "trial-s3":
        rom = MEDIA / "s3-firmware/usr/share/edk2/ovmf/OVMF.stateless.secboot.fd"
        with rom.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != "a256cba88c041fb5994bc640a0b10041a2fcdc0197d308ec4d91b59b0c03b708":
                raise ValueError("Unexpected S3 firmware digest; see the VM README")
        firmware = ["-machine", "q35,accel=kvm,smm=off", "-cpu", "host,svm=off", "-bios", str(rom)]
    elif PV_FIRMWARE.is_file():
        vars_file = state/"vars.json"
        if not vars_file.exists():
            shutil.copyfile(PV_FIRMWARE.with_name("lab-vars.json"),vars_file)
        firmware = ["-machine","q35,accel=kvm,smm=off","-cpu","host,svm=off",
                    "-bios",str(PV_FIRMWARE),"-device",f"uefi-vars-x64,jsonfile={vars_file}"]
    else:
        vars_file = state/"vars.fd"
        if not vars_file.exists():
            shutil.copyfile("/usr/share/qemu/edk2-i386-vars.fd",vars_file)
        firmware = ["-machine","q35,smm=on","-accel","tcg,thread=multi","-cpu","max",
                    "-global","driver=cfi.pflash01,property=secure,value=on",
                    "-drive","if=pflash,unit=0,format=raw,readonly=on,file=/usr/share/qemu/edk2-x86_64-secure-code.fd",
                    "-drive",f"if=pflash,unit=1,format=raw,file={vars_file}"]
    args = ["qemu-system-x86_64", "-name", "Rogue-W11-Acceptance",*firmware,
            "-smp", "2,sockets=1,cores=2,threads=1" if standby_copy else "4,sockets=1,cores=4,threads=1", "-m",
            "1024" if mode == "firmware" else "4096" if standby_copy else "8192",
            "-smbios", "type=1,manufacturer=QEMU,product=Rogue Acceptance VM",
            "-global", "ICH9-LPC.disable_s3=0", "-rtc", "base=localtime",
            "-chardev", f"socket,id=tpm,path={RUN}/tpm", "-tpmdev", "emulator,id=tpm0,chardev=tpm",
            "-device", "tpm-crb,tpmdev=tpm0",
            "-vnc", f"unix:{RUN}/vnc", "-qmp", f"unix:{SOCKET},server=on,wait=off",
            "-qmp", f"unix:{RUN}/observer,server=on,wait=off",
            "-serial", f"unix:{RUN}/serial,server=on,wait=off",
            "-device", "qemu-xhci", "-device", "usb-tablet",
            "-drive", f"id=os,if=none,format=qcow2,file={disk}",
            "-device", "ide-hd,drive=os,bus=ide.0,bootindex=2"]
    if mode == "setup-disk":
        args.append("-no-reboot")
    if mode in ("trial-display","trial-smm"):
        args += ["-vga","virtio"]
    elif mode == "trial-s3":
        args += ["-vga","none"]
    for i, (name, mac) in enumerate(CARDS.items()):
        args += ["-netdev", f"tap,id=port-{name},ifname=tap-{name},script=no,downscript=no",
                 "-device", f"virtio-net-pci,id=nic-{name},netdev=port-{name},mac={mac},bootindex={3+i}"]
    for i, (label, file) in enumerate([("setup", MEDIA/"windows11.iso"), ("answer", MEDIA/"answer.iso"),
                                       ("package", MEDIA/"package.iso"), ("identity", MEDIA/"identity.iso")], 1):
        if label == "answer" and mode == "finish":
            file=MEDIA/"finish.iso"
        if label == "answer" and mode == "trial-tools":
            file=MEDIA/"tools.iso"
        attach = ((from_dvd and label in ("setup","answer")) or
                  (mode == "setup-disk" and label == "answer") or
                  (trial and label == "package" and file.exists()))
        if attach and not file.exists():
            raise FileNotFoundError(file)
        options = f",file={file},format=raw" if attach else ""
        args += ["-drive", f"id={label},if=none,media=cdrom,readonly=on{options}", "-device",
                 f"ide-cd,id=cd-{label},drive={label},bus=ide.{i}" + (",bootindex=1" if label=="setup" and from_dvd else "")]
    tpm = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}/tpm",
                            "--ctrl", f"type=unixio,path={RUN}/tpm", "--terminate"],
                           start_new_session=True, stdout=subprocess.DEVNULL, stderr=open(RUN/"tpm.log", "w"))
    try:
        for _ in range(100):
            if (RUN/"tpm").is_socket():
                break
            if tpm.poll() is not None:
                raise RuntimeError((RUN/"tpm.log").read_text())
            time.sleep(.05)
        with (RUN/"qemu.log").open("w") as log:
            proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError((RUN/"qemu.log").read_text())
            try:
                print(qmp("query-status"))
                subprocess.Popen([sys.executable,__file__,"events",mode],stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
                return
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(.1)
        raise RuntimeError("QMP startup timeout")
    except Exception:
        tpm.terminate()
        raise


def snapshot():
    check_stopped()
    clean = DISK/"clean"
    overlay = DISK/"trial.qcow2"
    if clean.exists() or overlay.exists():
        raise RuntimeError("A snapshot or trial already exists")
    if not (DISK/"base.qcow2").is_file() or not (DISK/"clean-guest.json").exists():
        raise RuntimeError("Collect guest info from clean Windows and shut it down first")
    nvram="vars.json" if PV_FIRMWARE.is_file() else "vars.fd"
    for source in (DISK/"current"/nvram, DISK/"current"/"tpm"/"tpm2-00.permall"):
        if not source.is_file() or not source.stat().st_size:
            raise RuntimeError(f"Missing guest state {source}")
    subprocess.run(["qemu-img", "check", str(DISK/"base.qcow2")], check=True)
    shutil.copytree(DISK/"current", clean)
    subprocess.run(["qemu-img","create","-f","qcow2","-F","qcow2","-b",str(DISK/"base.qcow2"),str(overlay)],check=True)
    chain=json.loads(subprocess.check_output(["qemu-img","info","--output=json","--backing-chain",str(overlay)]))
    proof={"observer_epoch":time.time(),"guest":json.loads((DISK/"clean-guest.json").read_text()),
           "chain":[{"name":Path(item["filename"]).name,"virtual_size":item["virtual-size"]} for item in chain],
           "cold_state_sha256":{f:hashlib.sha256((clean/f).read_bytes()).hexdigest()
                                 for f in (nvram,"tpm/tpm2-00.permall")}}
    (MEDIA/"clean-snapshot.json").write_text(json.dumps(proof,indent=2)+"\n")


def restore():
    check_stopped()
    clean = DISK/"clean"
    if not clean.is_dir() or not (DISK/"base.qcow2").is_file() or not (DISK/"clean-guest.json").exists():
        raise RuntimeError("Missing clean snapshot")
    archive = DISK/f"previous-trial-{time.time_ns()}"
    archive.mkdir()
    for existing in [DISK/"trial.qcow2", DISK/"current", DISK/"smm-trial.qcow2", DISK/"smm-state"]:
        if existing.exists():
            existing.rename(archive/existing.name)
    shutil.copytree(clean, DISK/"current")
    subprocess.run(["qemu-img","create","-f","qcow2","-F","qcow2","-b",str(DISK/"base.qcow2"),str(DISK/"trial.qcow2")],check=True)
    print("Previous trial retained in",archive)


def guest(command, timeout):
    import secrets
    ident = secrets.token_hex(8)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(timeout)
        sock.connect(str(RUN/"serial"))
        sock.sendall(f"{ident} {command}\n".encode("ascii"))
        with sock.makefile("rb") as stream:
            deadline = time.monotonic() + timeout
            pending = bytearray()
            while time.monotonic() < deadline:
                sock.settimeout(max(.01,deadline-time.monotonic()))
                chunk = stream.read1(65536)
                if not chunk:
                    raise EOFError("Guest console closed")
                pending.extend(chunk)
                if len(pending) > 2 * 1024 * 1024:
                    raise ValueError(f"Oversized serial response to {command}")
                if b"\n" not in chunk:
                    continue
                lines = pending.split(b"\n")
                pending = lines.pop()
                for line in lines:
                    try:
                        reply = json.loads(line)
                    except (ValueError, UnicodeDecodeError):
                        continue
                    if isinstance(reply,dict) and reply.get("id") == ident:
                        break
                else:
                    continue
                if reply.get("id") == ident:
                    if command == "info" and reply.get("ok") and not (DISK/"clean").exists():
                        info = reply["result"]
                        macs = {row["MacAddress"].lower().replace("-",":") for row in info.get("adapters",[]) if row.get("MacAddress")}
                        if (not info["installed"] and info.get("setup_finished") and info["arch"] == "AMD64" and
                            int(info["build"].split(".",1)[0]) >= 22000 and
                            info["product"] == "EnterpriseEval" and macs.issuperset(CARDS.values())):
                            (DISK/"clean-guest.json").write_text(json.dumps(info,indent=2))
                    print(json.dumps(reply,ensure_ascii=True))
                    return 0 if reply["ok"] else 1
            raise TimeoutError("Guest command timeout")


def winpe(action):
    """Fixed local console commands for the staging DVD in Microsoft WinPE."""
    opts={"finish":r"for %i in (c d e f g h i j k l) do if exist %i:\finish.cmd call %i:\finish.cmd",
          "log":r"type x:\RogueLab-boot.log"}
    keymap={" ":("spc",),"\\":("backslash",),".":("dot",),":":("shift","semicolon"),
            "%":("shift","5"),"(":("shift","9"),")":("shift","0"),"-":("minus",)}
    def send(keys):
        qmp("send-key",keys=[{"type":"qcode","data":x} for x in keys],**{"hold-time":15})
        time.sleep(.07)
    if action=="finish":
        send(("shift","f10"))
        time.sleep(2)
    for ch in opts["finish" if action=="retry" else action].lower():
        send(keymap.get(ch,(ch,)))
    send(("ret",))


def events(mode):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(str(RUN/"observer"))
        with sock.makefile("rwb",buffering=0) as stream, (MEDIA/"qmp-events.jsonl").open("a",buffering=1) as log:
            stream.readline()
            stream.write(b'{"execute":"qmp_capabilities"}\n')
            for line in stream:
                msg=json.loads(line)
                if msg.get("event") in {"RESET","SHUTDOWN","GUEST_PANICKED","STOP","RESUME","SUSPEND","WAKEUP","WATCHDOG"}:
                    log.write(json.dumps(dict(mode=mode,**msg))+"\n")


def capture(action, name):
    if not name or not name.isascii() or not name.replace("-", "").isalnum():
        raise ValueError("Use a unique alphanumeric run name")
    path = MEDIA/"captures"/name
    if action == "begin":
        path.mkdir(parents=True, exist_ok=False)
        for nic in CARDS:
            with (path / f"{nic}.log").open("w") as log:
                proc = subprocess.Popen(["tcpdump", "-Z", "root", "-B", "8192", "-U", "-n",
                                         "-i", f"tap-{nic}", "-s", "0", "-w", str(path/f"{nic}.pcap")],
                                        stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
            (RUN/f"capture-{name}-{nic}.pid").write_text(str(proc.pid))
        time.sleep(1)
        for nic in CARDS:
            if "listening on" not in (path/f"{nic}.log").read_text():
                raise RuntimeError((path/f"{nic}.log").read_text())
    else:
        for nic in CARDS:
            pidfile = RUN/f"capture-{name}-{nic}.pid"
            pid = int(pidfile.read_text())
            if Path(f"/proc/{pid}/comm").read_text().strip() != "tcpdump" or os.fsencode(path/f"{nic}.pcap") not in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0"):
                raise RuntimeError("Capture process identity changed")
            os.kill(pid, signal.SIGINT)
            pidfile.unlink()
        for nic, mac in CARDS.items():
            for _ in range(100):
                if "dropped by kernel" in (path/f"{nic}.log").read_text():
                    break
                time.sleep(.1)
            with (path/f"{nic}.tsv").open("w") as out:
                subprocess.run(["tshark","-n","-r",str(path/f"{nic}.pcap"),"-Y",f"eth.src == {mac} && (ip || ipv6)",
                                "-T","fields","-e","frame.time_epoch","-e","ip.dst","-e","ipv6.dst","-e","tcp.dstport",
                                "-e","udp.srcport","-e","udp.dstport","-E","occurrence=f"],stdout=out,check=True)
            print((path/f"{nic}.log").read_text().strip())
    print(time.time())


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="action",required=True)
    subs.add_parser("launch").add_argument("mode", choices=["firmware","install","finish","setup-disk","base","trial","trial-tools","trial-display","trial-smm","trial-s3"])
    subs.add_parser("snapshot")
    subs.add_parser("restore")
    subs.add_parser("events").add_argument("mode")
    subs.add_parser("winpe").add_argument("operation",choices=["finish","retry","log"])
    serial = subs.add_parser("guest")
    serial.add_argument("command")
    serial.add_argument("--timeout", type=int, default=90)
    monitor = subs.add_parser("monitor")
    monitor.add_argument("command")
    monitor.add_argument("arguments", nargs="?", default="{}")
    cap = subs.add_parser("capture")
    cap.add_argument("operation", choices=["begin","end"])
    cap.add_argument("name")
    args = p.parse_args()
    if args.action == "launch":
        launch(args.mode)
    elif args.action == "snapshot":
        snapshot()
    elif args.action == "restore":
        restore()
    elif args.action == "events":
        events(args.mode)
    elif args.action == "winpe":
        winpe(args.operation)
    elif args.action == "guest":
        raise SystemExit(guest(args.command, args.timeout))
    elif args.action == "monitor":
        print(json.dumps(qmp(args.command, **json.loads(args.arguments))))
    else:
        capture(args.operation, args.name)
