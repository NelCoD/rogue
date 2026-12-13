"""Build Betty and a Windows x64 MSI from the shared Go client and Flutter SDK."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WIN = HERE / 'service'
TOOLS = ROOT / 'state/build-tools'
DIST = ROOT / 'dist'
BUILD = HERE / 'build'
FLUTTER = Path(shutil.which('flutter.bat') or DIST / 'flutter/bin/flutter.bat')
ZIG = Path(shutil.which('zig.exe') or TOOLS / 'zig-x86_64-windows-0.15.2/zig.exe')
WINTUN_SHA = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
WIX = Path(shutil.which('wix.exe') or TOOLS / 'wix/wix.exe')


def run(*command, cwd=HERE):
    subprocess.run(command, cwd=cwd, check=True)


def go_output(*args):
    return subprocess.check_output(['go', *args], cwd=WIN, text=True).strip()


def build_service(stage, licenses):
    archive = TOOLS / 'wintun-0.14.1.zip'
    if hashlib.sha256(archive.read_bytes()).hexdigest() != WINTUN_SHA:
        raise ValueError('Wintun 0.14.1 checksum mismatch')
    with zipfile.ZipFile(archive) as driver:
        (stage/'wintun.dll').write_bytes(driver.read('wintun/bin/amd64/wintun.dll'))
        (licenses/'Wintun.txt').write_bytes(driver.read('wintun/LICENSE.txt'))
    for package, output, folder in [('.', 'betty-service.exe', WIN),
                                    ('./cmd/betty-profile', 'betty-profile.exe', HERE.parent/'core')]:
        run('go', 'mod', 'verify', cwd=folder)
        run('go', 'build', '-trimpath', '-mod=readonly', '-buildvcs=false', '-ldflags=-s -w',
            '-o', stage/output, package, cwd=folder)
    run(ZIG, 'cc', '-target', 'x86_64-windows-gnu', '-O2', '-g0', '-s', '-Wall', '-Werror',
        '-shared', WIN/'guard/guard.c', '-lfwpuclnt', '-o', stage/'betty-guard.dll')
    shutil.copyfile(WIN/'geo/DB-IP.txt', licenses/'DB-IP.txt')
    shutil.copyfile(ZIG.parent/'LICENSE', licenses/'Zig.txt')
    shutil.copyfile(ZIG.parent/'lib/libc/mingw/COPYING', licenses/'MinGW.txt')
    shutil.copyfile(Path(go_output('env','GOROOT'))/'LICENSE',licenses/'Go.txt')
    for module in ('github.com/Microsoft/go-winio','golang.org/x/sys','golang.zx2c4.com/wintun',
                   'golang.zx2c4.com/wireguard/windows','gvisor.dev/gvisor','github.com/google/btree',
                   'golang.org/x/exp','golang.org/x/time'):
        directory = Path(json.loads(go_output('list','-m','-json',module))['Dir'])
        filename = 'COPYING' if module.endswith('/windows') else 'LICENSE'
        shutil.copyfile(directory/filename, licenses/(module.split('/')[-1]+'.txt'))


def build_ui(stage, licenses):
    options = ['--offline'] if os.environ.get('BETTY_OFFLINE') == '1' else []
    run(FLUTTER, '--no-version-check', 'pub', 'get', '--enforce-lockfile', *options)
    run(FLUTTER, 'assemble', '--no-version-check', '--output=build', '-dTargetPlatform=windows-x64',
        '-dBuildMode=release', '-dTargetFile=lib/main.dart', '-dTreeShakeIcons=true',
        'release_bundle_windows-x64_assets')
    engine = FLUTTER.parent/'cache/artifacts/engine'
    release = engine/'windows-x64-release'
    # Keep stale development assets out of the release payload.
    for asset in ('AssetManifest.bin', 'FontManifest.json', 'NativeAssetsManifest.json', 'NOTICES.Z',
                  'assets/betty.png', 'fonts/MaterialIcons-Regular.otf',
                  'packages/material_ui/shaders/ink_sparkle.frag',
                  'shaders/ink_sparkle.frag', 'shaders/stretch_effect.frag'):
        dst = stage/'data/flutter_assets'/asset
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(BUILD/'flutter_assets'/asset, dst)
    shutil.copyfile(BUILD/'windows/app.so', stage/'data/app.so')
    shutil.copyfile(engine/'windows-x64/icudtl.dat', stage/'data/icudtl.dat')
    shutil.copyfile(release/'flutter_windows.dll',stage/'flutter_windows.dll')
    shutil.copyfile(release/'license.windows_flutter.md',licenses/'Flutter.md')
    (BUILD/'icon.rc').write_text('1 ICON "windows/betty.ico"\n')
    run('windres',BUILD/'icon.rc','-O','coff','-o',BUILD/'icon.o')
    run('g++','-std=c++17','-Wall','-O2','-static','-s','-municode','-mwindows',
        '-I',release,'windows/betty.cpp',BUILD/'icon.o',release/'flutter_windows.dll',
        '-ldwmapi','-lole32','-lcomdlg32','-o',stage/'betty.exe')


def installer(stage, *, wxs='windows/betty.wxs'):
    include = ET.Element('Include', xmlns='http://wixtoolset.org/schemas/v4/wxs')
    for file in sorted(stage.rglob('*')):
        if not file.is_file():
            continue
        relative = file.relative_to(stage)
        if relative.parts[0] not in ('betty-profile.exe','wintun.dll','betty-guard.dll',
                                     'flutter_windows.dll','data','licenses'):
            continue
        component = ET.SubElement(include,'Component')
        if relative.parent != Path('.'):
            component.set('Subdirectory',str(relative.parent))
        ET.SubElement(component,'File',Source=str(file),KeyPath='yes')
    ET.ElementTree(include).write(BUILD/'payload.wxi',encoding='utf-8')
    run(WIX, 'build','-arch','x64','-d','Stage='+str(stage),'-I',BUILD,
        '-intermediateFolder',BUILD/'wix',wxs,'-o',BUILD/'betty-x64.msi')
    os.replace(BUILD/'betty-x64.msi',DIST/'betty-x64.msi')
    shutil.copyfile(stage/'betty-profile.exe',DIST/'betty-profile.exe')


if __name__ == '__main__':
    os.environ.update(GOOS='windows',GOARCH='amd64',CGO_ENABLED='0',GOWORK='off',
                      ZIG_GLOBAL_CACHE_DIR=str(TOOLS/'zig-cache'))
    BUILD.mkdir(exist_ok=True)
    DIST.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BUILD) as temp:
        stage = Path(temp)
        licenses = stage/'licenses'
        licenses.mkdir()
        build_ui(stage, licenses)
        build_service(stage, licenses)
        installer(stage)
    print(DIST/'betty-x64.msi')
