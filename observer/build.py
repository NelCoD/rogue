"""Build a portable directory with a Windows GUI and a ZIP for distribution."""
from pathlib import Path
import hashlib
import math
import os
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORK = ROOT / 'state/observer-build'
DIST = ROOT / 'dist'


def icon(path):
    """Render the same concentric rings used in the title bar at Windows icon sizes."""
    sizes = [16, 24, 32, 48, 64]
    directory = bytearray(struct.pack('<HHH', 0, 1, len(sizes)))
    pixels = bytearray()
    for size in sizes:
        image = bytearray(struct.pack('<IiiHHIIiiII', 40, size, size*2, 1, 32, 0, 0, 0, 0, 0, 0))
        for y in range(size):
            for x in range(size):
                radius = math.hypot(x + .5 - size/2, y + .5 - size/2) / size
                color = (27, 17, 12, 255)
                if radius > .49:
                    color = (0, 0, 0, 0)
                elif .38 < radius < .45 or radius < .09:
                    color = (189, 229, 93, 255)
                elif .17 < radius < .24:
                    color = (255, 180, 118, 255)
                image.extend(color)
        image.extend(bytes(4 * ((size+31)//32) * size))
        directory.extend(struct.pack('<BBBBHHII', size, size, 0, 0, 1, 32, len(image),
                                     6 + 16 * len(sizes) + len(pixels)))
        pixels.extend(image)
    path.write_bytes(directory + pixels)


def build(dist=DIST, *, guest=False):
    if sys.platform != 'win32':
        raise SystemExit('Build Observer on Windows x64')
    deps = WORK / 'deps'
    env = dict(os.environ, PYTHONPATH=str(deps), PYTHONDONTWRITEBYTECODE='1')
    WORK.mkdir(parents=True, exist_ok=True)
    if guest:
        subprocess.run([sys.executable, '-m', 'PyInstaller', '--onefile', '--noconfirm',
                        '--log-level', 'WARN', '--paths', str(HERE),
                        '--specpath', str(WORK), '--workpath', str(WORK / 'obj'),
                        '--distpath', str(WORK), '--add-data',
                        f'{HERE / "traffic_detection/references.json"}:traffic_detection',
                        str(HERE / 'tests/guest_sensor.py')], env=env, cwd=HERE, check=True)
        return
    icon(WORK / 'Observer.ico')
    subprocess.run([sys.executable, '-m', 'PyInstaller', '--noconfirm', '--noupx',
                    '--log-level', 'WARN', '--windowed', '--name', 'Observer',
                    '--icon', str(WORK / 'Observer.ico'),
                    '--add-data', f'{WORK / "Observer.ico"}:.',
                    '--specpath', str(WORK), '--workpath', str(WORK / 'obj'), '--distpath', str(dist),
                    '--add-data', f'{HERE / "traffic_detection/references.json"}:traffic_detection',
                    '--add-data', f'{HERE / "tests/validation.json.gz"}:tests', str(HERE / 'main.py')],
                   cwd=HERE, env=env, check=True)
    exe = dist / 'Observer/Observer.exe'
    subprocess.run([exe, '--self-test'], cwd=dist, check=True, timeout=45,
                   creationflags=subprocess.CREATE_NO_WINDOW)
    # Keep the CLI console and the GUI bootloaders independent. The elevated
    # worker uses the same onedir executable as its caller.
    subprocess.run([sys.executable, '-m', 'PyInstaller', '--noconfirm', '--noupx',
                    '--log-level', 'WARN', '--console', '--name', 'ObserverCLI',
                    '--collect-submodules', 'dns.rdtypes',
                    '--icon', str(WORK / 'Observer.ico'),
                    '--specpath', str(WORK), '--workpath', str(WORK / 'obj'),
                    '--distpath', str(dist/'Observer'),
                    '--add-data', f'{HERE / "traffic_detection/references.json"}:traffic_detection',
                    '--add-data', f'{HERE / "traffic_detection/calibration.json.gz"}:traffic_detection',
                    '--add-data', f'{HERE / "tests/validation.json.gz"}:tests', str(HERE / 'trial.py')],
                   cwd=HERE, env=env, check=True)
    cli = dist / 'Observer/ObserverCLI/ObserverCLI.exe'
    subprocess.run([cli, 'self-test'], cwd=dist, check=True, timeout=45,
                   creationflags=subprocess.CREATE_NO_WINDOW)
    for doc in ('README.md', 'TSPU.md', 'VALIDATION.md'):
        shutil.copyfile(HERE / doc, dist / 'Observer' / doc)
    archive = Path(shutil.make_archive(str(dist / 'Observer-windows-x64'), 'zip', dist, 'Observer'))
    with archive.open('rb') as file:
        digest = hashlib.file_digest(file, 'sha256').hexdigest()
    archive.with_suffix('.zip.sha256').write_text(f'{digest}  {archive.name}\n', encoding='ascii')
    print(exe)
    print(cli)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--guest', action='store_true')
    parser.add_argument('--distpath', type=Path, default=DIST)
    args = parser.parse_args()
    build(args.distpath.resolve(), guest=args.guest)
