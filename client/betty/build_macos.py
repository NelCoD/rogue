"""Build the local Betty macOS installer without installing it or changing networking."""
import hashlib
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
DIST = HERE.parents[1] / 'dist'
HELPER = 'local.rogue.betty.utun'
INSTALLER = HERE / 'macos/Installer'
DAEMON = {
    'Label': HELPER,
    'ProgramArguments': [f'/Library/PrivilegedHelperTools/{HELPER}'],
    'ThrottleInterval': 1,
    'Sockets': {'Control': {
        'SockPathName': f'/var/run/{HELPER}.sock',
        'SockPathOwner': 0, 'SockPathGroup': 80, 'SockPathMode': 0o660,
    }},
}


def run(*args, cwd=HERE):
    subprocess.run(args, cwd=cwd, check=True)


def host_hash(app):
    host = app / 'Contents/Helpers/betty-host'
    run('/usr/bin/codesign', '--verify', '--strict', host)
    details = subprocess.check_output(
        ['/usr/bin/codesign', '-d', '--arch', 'arm64', '-vvv', host],
        stderr=subprocess.STDOUT, text=True)
    match = re.search(r'^CDHash=([0-9a-f]{40})$', details, re.MULTILINE)
    if not match or not re.search(r'^CodeDirectory .*flags=.*\bruntime\b', details, re.MULTILINE):
        raise SystemExit('Missing hardened arm64 host signature')
    return match.group(1)


def verify_package(package, app, helper, pin):
    expanded = package.parent / 'expanded'
    run('/usr/sbin/pkgutil', '--expand-full', package, expanded)
    bundled = expanded / 'app.pkg/Payload/Betty.app'
    network = expanded / 'utun.pkg/Payload' / HELPER
    plist = expanded / 'daemon.pkg/Payload' / (HELPER + '.plist')
    run('/usr/bin/plutil', '-lint', plist)
    if plistlib.loads(plist.read_bytes()) != DAEMON:
        raise SystemExit('Unexpected LaunchDaemon configuration')
    if host_hash(bundled) != pin or pin.encode() not in network.read_bytes():
        raise SystemExit('Mismatched host and daemon')
    for component, name in [('app', 'preinstall'), ('daemon', 'postinstall')]:
        script = expanded / f'{component}.pkg/Scripts' / name
        run('/bin/sh', '-n', script)
        run('/usr/bin/cmp', INSTALLER / f'{component}-scripts' / name, script)
        if not os.access(script, os.X_OK):
            raise SystemExit(f'Not executable: {name}')
    for component, name, mode in [('app', 'Betty.app/Contents/Helpers/betty-host', '100755'),
                                  ('utun', HELPER, '100755'),
                                  ('daemon', HELPER + '.plist', '100644')]:
        bom = expanded / f'{component}.pkg/Bom'
        listing = subprocess.check_output(['/usr/bin/lsbom', bom], text=True)
        if not any(row.split('\t')[:3] == ['./' + name, mode, '0/0']
                   for row in listing.splitlines()):
            raise SystemExit(f'Incorrect owner or permissions: {name}')
    # Compare framework symlinks themselves, without revisiting Versions/A.
    run('/usr/bin/diff', '--no-dereference', '-rq', app, bundled)
    run('/usr/bin/cmp', helper, network)
    run('/usr/bin/codesign', '--verify', '--deep', '--strict', bundled)
    run('/usr/bin/codesign', '--verify', '--strict', network)
    assets = bundled / 'Contents/Frameworks/App.framework/Resources/flutter_assets'
    for path in ('shaders/scene.frag', 'assets/continents.png', 'assets/betty.png',
                 *(f'assets/motion/{clip}.webp' for clip in ('alert', 'listen', 'settle', 'wag', 'yawn'))):
        if not (assets / path).stat().st_size:
            raise SystemExit(f'Empty scene asset: {path}')


def main():
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        raise SystemExit('Build this local package on an Apple Silicon Mac.')
    # The Flutter runner also builds betty-host during ordinary flutter run/build.
    os.environ.setdefault('MACOSX_DEPLOYMENT_TARGET', '13.0')
    offline = ['--offline'] if os.getenv('BETTY_OFFLINE') == '1' else []
    run('flutter', '--no-version-check', 'pub', 'get', '--enforce-lockfile', *offline)
    # Keep macOS package updates independent from other platform build numbers.
    build = os.getenv('BETTY_BUILD_NUMBER', '12')
    if not build.isascii() or not build.isdecimal() or int(build) < 1:
        raise SystemExit('Expected a positive numeric macOS build number')
    run('flutter', '--no-version-check', 'build', 'macos', '--release', '--no-pub',
        '--build-number', build)
    app = HERE / 'build/macos/Build/Products/Release/Betty.app'
    info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
    if info['CFBundleVersion'] != build:
        raise SystemExit('Unexpected macOS build number')
    version = f"{info['CFBundleShortVersionString']}.{info['CFBundleVersion']}"
    DIST.mkdir(exist_ok=True)
    package = DIST / f"Betty-{info['CFBundleShortVersionString']}-{info['CFBundleVersion']}-macOS-arm64.pkg"
    with tempfile.TemporaryDirectory(dir=HERE / 'build') as temp:
        work = Path(temp)
        helper_payload = work / 'network'
        helper_payload.mkdir()
        helper = helper_payload / HELPER
        pin = host_hash(app)
        daemon_payload = work / 'daemon'
        daemon_payload.mkdir()
        plist = daemon_payload / (HELPER + '.plist')
        plist.write_bytes(plistlib.dumps(DAEMON))
        plist.chmod(0o644)
        run(os.getenv('BETTY_GO', 'go'), 'build', '-trimpath', '-mod=readonly',
            '-ldflags', f'-X main.hostCDHash={pin}', '-o', helper,
            './cmd/betty-utun', cwd=HERE / 'service')
        helper.chmod(0o755)
        run('/usr/bin/codesign', '--force', '--options', 'runtime', '--sign', '-', helper)
        run('/usr/bin/codesign', '--verify', '--deep', '--strict', app)
        # Each component installs into an existing system directory. The payload
        # only owns Betty files, never /Applications or /Library themselves.
        app_pkg = work / 'app.pkg'
        helper_pkg = work / 'utun.pkg'
        daemon_pkg = work / 'daemon.pkg'
        run('/usr/bin/pkgbuild', '--component', app, '--install-location', '/Applications',
            '--scripts', INSTALLER / 'app-scripts',
            '--identifier', 'local.rogue.betty.app', '--version', version, app_pkg)
        run('/usr/bin/pkgbuild', '--root', helper_payload, '--install-location',
            '/Library/PrivilegedHelperTools', '--identifier', HELPER,
            '--version', version, '--ownership', 'recommended', helper_pkg)
        run('/usr/bin/pkgbuild', '--root', daemon_payload, '--install-location',
            '/Library/LaunchDaemons', '--identifier', HELPER + '.launchd',
            '--scripts', INSTALLER / 'daemon-scripts', '--version', version,
            '--ownership', 'recommended', daemon_pkg)
        requirements = work / 'requirements.plist'
        requirements.write_bytes(plistlib.dumps({'arch': ['arm64'], 'os': ['13.0']}))
        run('/usr/bin/productbuild', '--product', requirements, '--package', app_pkg,
            '--package', helper_pkg, '--package', daemon_pkg, work / package.name)
        verify_package(work / package.name, app, helper, pin)
        digest = hashlib.sha256((work / package.name).read_bytes()).hexdigest()
        checksum = work / (package.name + '.sha256')
        checksum.write_text(f'{digest}  {package.name}\n')
        latest = work / 'Betty-macOS-arm64.pkg'
        shutil.copyfile(work / package.name, latest)
        os.replace(work / package.name, package)
        os.replace(checksum, DIST / checksum.name)
        os.replace(latest, DIST / latest.name)
    print(package)


if __name__ == '__main__':
    main()
