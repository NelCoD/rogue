#!/usr/bin/env python3
"""Build a Windows x64 release from an explicit file list in a fresh directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
WINTUN_SHA = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
INSTALLER_FILES = ('README.md', 'profile.example.json', 'setup.ps1',
                   'gui/RogueWindow.cs', 'gui/Appearance.cs', 'gui/AppExclusions.cs', 'gui/Scene.png', 'gui/app.manifest')


def build(archive, output):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != WINTUN_SHA:
        raise ValueError('Wintun 0.14.1 archive SHA-256 mismatch')
    env = dict(os.environ, GOOS='windows', GOARCH='amd64', CGO_ENABLED='0', GOWORK='off')
    def go(*args):
        return subprocess.check_output(['go', *args], cwd=HERE, env=env, text=True).strip()

    with tempfile.TemporaryDirectory(prefix='rogue-x64-') as tmp:
        stage = Path(tmp)
        licenses = stage/'licenses'
        licenses.mkdir()
        shutil.copyfile(HERE/'geo/DB-IP.txt', licenses/'DB-IP.txt')
        dst = stage/'acceptance'
        dst.mkdir()
        (stage/'gui').mkdir()
        for name in INSTALLER_FILES:
            shutil.copyfile(HERE/name, stage/name)
        for name in ('WINDOWS.md','snapshot.ps1','canaries.ps1','audit.py','live-baseline.ps1'):
            shutil.copyfile(HERE/'acceptance'/name, dst/name)
        with zipfile.ZipFile(archive) as driver:
            (stage/'wintun.dll').write_bytes(driver.read('wintun/bin/amd64/wintun.dll'))
            (licenses/'Wintun-binary.txt').write_bytes(driver.read('wintun/LICENSE.txt'))
        go('mod','verify')
        for target, name in [('.', 'rogue.exe'),('./cmd/echo-check','echo-check.exe')]:
            go('build','-mod=readonly','-trimpath','-buildvcs=false','-ldflags=-s -w','-o',str(stage/name),target)
        subprocess.run(['zig','cc','-target','x86_64-windows-gnu','-O2','-Wall','-Werror','-g0','-s',
                        '-shared',str(HERE/'guard/guard.c'),'-lfwpuclnt','-lrpcrt4','-o',str(stage/'rogue-guard.dll')],check=True)
        for name in ('rogue.exe','echo-check.exe','rogue-guard.dll','wintun.dll'):
            pe = (stage/name).read_bytes()
            offset, = struct.unpack_from('<I',pe,0x3c)
            if pe[offset:offset+6] != b'PE\x00\x00\x64\x86' or struct.unpack_from('<H',pe,offset+24)[0] != 0x20b:
                raise ValueError('not PE32+ AMD64: '+name)
        goroot = Path(go('env','GOROOT'))
        shutil.copyfile(goroot/'LICENSE',licenses/'Go.txt')
        for mod in ('golang.org/x/sys','golang.zx2c4.com/wintun','golang.zx2c4.com/wireguard/windows',
                    'gvisor.dev/gvisor','github.com/google/btree','golang.org/x/exp','golang.org/x/time'):
            directory = Path(json.loads(go('list','-m','-json',mod))['Dir'])
            license_file = directory/('COPYING' if mod.endswith('/windows') else 'LICENSE')
            shutil.copyfile(license_file, licenses/(mod.split('/')[-1]+'.txt'))
        zigroot = Path(shutil.which('zig')).resolve().parent
        shutil.copyfile(zigroot/'LICENSE', licenses/'Zig.txt')
        shutil.copyfile(zigroot/'lib/libc/mingw/COPYING', licenses/'MinGW.txt')
        # Temporary build outputs, the repository PKI, imported profiles and
        # environment files cannot enter this allowlist.
        names = ['rogue.exe','echo-check.exe','wintun.dll','rogue-guard.dll',*INSTALLER_FILES]
        names += [p.relative_to(stage).as_posix() for d in (licenses,dst) for p in sorted(d.iterdir())]
        output.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as pending:
            tmpzip = Path(pending.name)
        try:
            with zipfile.ZipFile(tmpzip,'w') as package:
                for name in names:
                    info = zipfile.ZipInfo(name)
                    package.writestr(info,(stage/name).read_bytes(),compress_type=zipfile.ZIP_DEFLATED)
            with zipfile.ZipFile(tmpzip) as package:
                if package.testzip() is not None: raise ValueError('zip integrity failure')
            tmpzip.chmod(0o644)
            os.replace(tmpzip,output)
        finally:
            tmpzip.unlink(missing_ok=True)
    print(hashlib.sha256(output.read_bytes()).hexdigest(),output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wintun',required=True,type=Path,help='official wintun-0.14.1.zip')
    parser.add_argument('--output',type=Path,default=HERE.parents[1]/'dist/rogue-vpn-windows-x64.zip')
    args=parser.parse_args()
    build(args.wintun,args.output)
