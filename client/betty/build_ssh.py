"""Build the private Betty SSH variant from the verified stage05 MSI, offline."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

import build_windows as build

BASE = build.DIST / 'Betty-1.1.2-stage05-x64.msi'
BASE_SHA = 'c1e67f8757fd1f5997ad90a7b68c196153901bb9237a0b9424c41f8ad2ef0a67'
TARGET = build.DIST / 'Betty-1.1.2-stage05-SSH-x64.msi'
SERVICE = Path('betty-service.exe')
GUARD = Path('betty-guard.dll')


def sha(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def require(value, reason):
    if not value:
        raise ValueError(reason)


def unpack(file, work):
    work.mkdir()
    out = work/'package.wxs'
    subprocess.run([build.WIX, 'msi', 'decompile', file, '-x', work/'files', '-o', out], check=True)
    tree = ET.parse(out)
    package = tree.find('{*}Package')
    require(package.get('Version') == '1.1.2' and package.get('UpgradeCode', '').strip('{}').upper()
            == '7E840900-97B4-4678-97C3-759D17B5457F', 'wrong package identity')
    require([e.get('Name') for e in tree.findall('.//{*}ServiceInstall')] == ['BettyVPN'], 'wrong service')
    files = {}

    def walk(node, folder):
        for item in node:
            tag = item.tag.split('}')[-1]
            if tag == 'Component':
                walk(item, folder)
            elif tag in ('File', 'Directory'):
                name = item.attrib['Name']
                require(Path(name).name == name and name not in ('.', '..'), 'unsafe target')
                path = folder / name
                if tag == 'Directory':
                    walk(item, path)
                else:
                    key = item.attrib['Id']
                    require(all(c.isalnum() or c in '._' for c in key) and key not in ('.', '..'), 'unsafe ID')
                    require(path not in files, 'duplicate target')
                    files[path] = work/'files/File'/key
    walk(tree.find(".//{*}Directory[@Id='InstallFolder']"), Path())
    require(len(files) == len(tree.findall('.//{*}File')) == 30, 'unexpected file count')
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('hosts', nargs=2, type=ipaddress.IPv4Address)
    hosts = parser.parse_args().hosts
    require(len(set(hosts)) == 2 and all(h.is_global and not h.is_multicast for h in hosts),
            'provide two distinct public IPv4 addresses')
    pair = ','.join(map(str, hosts))
    require(sha(BASE) == BASE_SHA, 'unexpected baseline MSI')
    require(not any(p.exists() for p in (TARGET, Path(str(TARGET)+'.sha256'), TARGET.with_suffix('.json'))),
            'delivery already exists')
    os.environ.update(GOOS='windows', GOARCH='amd64', CGO_ENABLED='1', GOWORK='off',
                      GOTOOLCHAIN='go1.27.4', GOPROXY='off',
                      ZIG_GLOBAL_CACHE_DIR=str(build.TOOLS/'zig-cache'),
                      ZIG_LOCAL_CACHE_DIR=str(build.TOOLS/'zig-local'))
    build.BUILD.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build.BUILD, prefix='ssh-') as name:
        work = Path(name)
        stage = work/'stage'
        build.BUILD = work/'build'
        build.DIST = work/'out'
        for folder in (stage, build.BUILD, build.DIST):
            folder.mkdir()
        original = unpack(BASE, work/'base')
        for path, src in original.items():
            dest = stage/path
            dest.parent.mkdir(parents=True, exist_ok=True)
            if path not in (SERVICE, GUARD):
                shutil.copyfile(src, dest)
        build.run('go', 'build', '-trimpath', '-mod=readonly', '-buildvcs=false',
                  '-ldflags=-s -w -X main.sshIPv4Pair='+pair, '-o', stage/SERVICE, '.', cwd=build.WIN)
        require(pair.encode('ascii') in (stage/SERVICE).read_bytes(), 'missing SSH host pair')
        build.run(build.ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-O2', '-g0', '-s', '-Wall',
                  '-Werror', '-DBETTY_SSH=1', '-shared', build.WIN/'guard/guard.c',
                  '-lfwpuclnt', '-o', stage/GUARD)
        # Inspect the export directory without loading executable code.
        exports = subprocess.check_output(['objdump', '-p', stage/GUARD], text=True)
        for symbol in ('GuardSSH', 'GuardDirect', 'GuardArm', 'GuardSession', 'GuardPolicy', 'GuardClose'):
            require(symbol in exports.split(), 'missing guard export '+symbol)
        wxs = work/'ssh.wxs'
        source = (build.HERE/'windows/betty.wxs').read_text('utf8')
        require(source.count('<Package Name="betty"') == 1, 'unexpected installer template')
        # This historical repack keeps the version of the stage05 payload.
        version = ET.fromstring(source).find('{*}Package').attrib['Version']
        source = source.replace(f'Version="{version}"', 'Version="1.1.2"', 1)
        wxs.write_text(source.replace('<Package Name="betty"', '<Package Name="betty (SSH)"'), encoding='utf8')
        build.installer(stage, wxs=wxs)
        built = build.DIST/'betty-x64.msi'
        actual = unpack(built, work/'verify')
        require(actual.keys() == original.keys(), 'MSI payload paths changed')
        expected = {p: sha(stage/p) for p in original}
        require({p: sha(f) for p, f in actual.items()} == expected, 'MSI round trip failed')
        require({p for p in expected if expected[p] != sha(original[p])} == {SERVICE, GUARD}, 'unexpected changes')
        digest = sha(built)
        with TARGET.open('xb') as out, built.open('rb') as src:
            shutil.copyfileobj(src, out)
        require(sha(TARGET) == digest, 'delivery hash')
        Path(str(TARGET)+'.sha256').write_text(digest+'  '+TARGET.name+'\n', encoding='ascii')
        report = dict(msi=TARGET.name, sha256=digest, base_sha256=BASE_SHA, unchanged_files=28,
                      hosts_sha256=hashlib.sha256(pair.encode()).hexdigest(), protocol='TCP', remote_port=22,
                      files={p.as_posix(): v for p, v in sorted(expected.items())})
        TARGET.with_suffix('.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf8')
        print('Verified 30 files. Changed only service and guard.', TARGET.name, digest)


if __name__ == '__main__':
    main()
