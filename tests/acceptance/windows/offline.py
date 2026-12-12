"""Apply the official Evaluation WIM to an unused regular file in the VM volume."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

ISO = Path("/media/lab/windows11.iso")
DEST = Path("/disk/win11-verified")
SIZE = 80 * 1024**3
HASH = "bc3f24086ebadc94489066b5ad78089e2cf5c3491e90e790bb81a2b199c10e38"


def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)


def verify_windows_files(wim,part):
    results={}
    for path in ("Windows/System32/config/SYSTEM","Windows/System32/config/SOFTWARE",
                 "Windows/System32/ntoskrnl.exe","Windows/System32/winload.efi"):
        expected=run("wimlib-imagex","extract",str(wim),"1",path,"--to-stdout",capture_output=True).stdout
        actual=run("ntfscat","-f",str(part),"/"+path,capture_output=True).stdout
        results[path]=hashlib.sha256(actual).hexdigest()
        if expected!=actual:
            raise RuntimeError(f"Applied file differs from WIM: {path}")
    return results


def prepare():
    DEST.mkdir(exist_ok=True)
    target=DEST/"base.qcow2"
    if target.exists() or (DEST/"clean").exists():
        raise RuntimeError("The offline guest already has a disk")
    with ISO.open("rb") as f:
        if hashlib.file_digest(f,"sha256").hexdigest()!=HASH:
            raise RuntimeError("Unexpected ISO hash")
    with tempfile.TemporaryDirectory(dir=DEST,prefix="imaging-") as work:
        tmp=Path(work)
        wim=tmp/"install.wim"
        with wim.open("xb") as f:
            run("7z","x","-so",str(ISO),"sources/install.wim",stdout=f)
        info=run("wimlib-imagex","info",str(wim),"1",capture_output=True,text=True).stdout
        if "Enterprise Evaluation" not in info or "26300" not in info:
            raise RuntimeError(info)
        print(info,flush=True)
        disk=tmp/"gpt.raw"
        with disk.open("xb") as f:
            f.truncate(SIZE)
        run("sgdisk","-n","1:2048:+300M","-t","1:ef00","-n","2:0:+16M","-t","2:0c01",
            "-n","3:0:0","-t","3:0700",str(disk))
        with disk.open("r+b",buffering=0) as image:
            image.seek(1024)
            entries=image.read(3*128)
            for n in (0,2):
                first,last=struct.unpack_from("<QQ",entries,128*n+32)
                part=tmp/("esp.raw" if n==0 else "windows.ntfs")
                with part.open("xb") as f:
                    f.truncate((last-first+1)*512)
                if n==0:
                    run("mkfs.fat","-F","32","-n","SYSTEM",str(part))
                else:
                    run("mkntfs","-F","-Q","-s","512","-p",str(first),"-S","63","-H","255","-L","Windows",str(part))
                    print("Applying verified WIM image 1 to the isolated NTFS partition",flush=True)
                    with (DEST/"apply.log").open("w") as log:
                        run("wimapply",str(wim),"1",str(part),"--check",stdout=log,stderr=subprocess.STDOUT)
                    import json
                    (DEST/"imaging-hashes.json").write_text(json.dumps(verify_windows_files(wim,part),indent=2))
                run("dd","if="+str(part),"of="+str(disk),"bs=4M","oflag=seek_bytes",
                    "seek="+str(first*512),"conv=sparse,notrunc","status=none")
        ready=tmp/"base.qcow2"
        run("qemu-img","convert","-f","raw","-O","qcow2",str(disk),str(ready))
        run("qemu-img","check",str(ready))
        window={"driver":"raw","offset":first*512,"size":part.stat().st_size,
                "file":{"driver":"qcow2","file":{"driver":"file","filename":str(ready)}}}
        run("qemu-img","compare","-f","raw",str(part),"json:"+json.dumps(window))
        if target.exists():
            raise FileExistsError(target)
        ready.rename(target)
        print("Offline Windows disk ready for Microsoft BCDBoot",flush=True)


if __name__=="__main__":
    prepare()
