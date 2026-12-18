"""Build the local Betty macOS installer without installing it or changing networking."""
import hashlib
import os
from pathlib import Path
import platform
import plistlib
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
DIST = HERE.parents[1] / 'dist'
HELPER = 'local.rogue.betty.utun'


def run(*args, cwd=HERE):
    subprocess.run(args, cwd=cwd, check=True)


def verify_package(package, app, helper):
    expanded = package.parent / 'expanded'
    run('/usr/sbin/pkgutil', '--expand-full', package, expanded)
    bundled = expanded / 'app.pkg/Payload/Betty.app'
    network = expanded / 'utun.pkg/Payload' / HELPER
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
    build = os.getenv('BETTY_BUILD_NUMBER')
    options = ['--build-number', build] if build else []
    run('flutter', '--no-version-check', 'build', 'macos', '--release', '--no-pub', *options)
    app = HERE / 'build/macos/Build/Products/Release/Betty.app'
    info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
    if build and info['CFBundleVersion'] != build:
        raise SystemExit('Unexpected macOS build number')
    version = f"{info['CFBundleShortVersionString']}.{info['CFBundleVersion']}"
    DIST.mkdir(exist_ok=True)
    package = DIST / f"Betty-{info['CFBundleShortVersionString']}-{info['CFBundleVersion']}-macOS-arm64.pkg"
    with tempfile.TemporaryDirectory(dir=HERE / 'build') as temp:
        work = Path(temp)
        helper_payload = work / 'network'
        helper_payload.mkdir()
        helper = helper_payload / HELPER
        run(os.getenv('BETTY_GO', 'go'), 'build', '-trimpath', '-mod=readonly', '-o', helper,
            './cmd/betty-utun', cwd=HERE / 'service')
        helper.chmod(0o755)
        run('/usr/bin/codesign', '--force', '--sign', '-', helper)
        run('/usr/bin/codesign', '--verify', '--deep', '--strict', app)
        # Each component installs into an existing system directory. The payload
        # only owns Betty files, never /Applications or /Library themselves.
        app_pkg = work / 'app.pkg'
        helper_pkg = work / 'utun.pkg'
        run('/usr/bin/pkgbuild', '--component', app, '--install-location', '/Applications',
            '--identifier', 'local.rogue.betty.app', '--version', version, app_pkg)
        run('/usr/bin/pkgbuild', '--root', helper_payload, '--install-location',
            '/Library/PrivilegedHelperTools', '--identifier', HELPER,
            '--version', version, '--ownership', 'recommended', helper_pkg)
        requirements = work / 'requirements.plist'
        requirements.write_bytes(plistlib.dumps({'arch': ['arm64'], 'os': ['13.0']}))
        run('/usr/bin/productbuild', '--product', requirements, '--package', app_pkg,
            '--package', helper_pkg, work / package.name)
        verify_package(work / package.name, app, helper)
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
