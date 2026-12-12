"""Pack a locally built Rogue Windows client ZIP into a standalone x64 installer."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
CSC = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'


def build(archive, output):
    with tempfile.TemporaryDirectory(prefix='rogue-setup-') as directory:
        work = Path(directory)
        with zipfile.ZipFile(archive) as package:
            if package.testzip() is not None:
                raise ValueError('corrupt client ZIP')
            for name in ('gui/app.manifest', 'gui/RogueWindow.cs', 'gui/Appearance.cs', 'gui/AppExclusions.cs', 'gui/Scene.png', 'setup.ps1'):
                if package.read(name) != (HERE / name).read_bytes():
                    raise ValueError('rebuild the client ZIP before compiling the installer')
            driver = hashlib.sha256(package.read('wintun.dll')).hexdigest()
            if driver != 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce':
                raise ValueError('unexpected Wintun driver')
            with zipfile.ZipFile(work / 'files.zip', 'x', compression=zipfile.ZIP_DEFLATED) as payload:
                for name in ('rogue.exe', 'echo-check.exe', 'rogue-guard.dll', 'wintun.dll', 'setup.ps1'):
                    payload.writestr(name, package.read(name))
                for name in package.namelist():
                    if name.startswith('licenses/') and name.endswith('.txt') and name.count('/') == 1:
                        payload.writestr(name, package.read(name))
                flags = [str(CSC), '/noconfig', '/nologo', '/target:winexe', '/platform:x64',
                         '/optimize+', '/codepage:65001', '/win32manifest:' + str(HERE / 'gui/app.manifest'),
                         '/r:System.dll', '/r:System.Core.dll', '/r:System.Drawing.dll', '/r:System.Windows.Forms.dll']
                subprocess.run([*flags, '/out:RogueVPN.exe', '/resource:' + str(HERE / 'gui/Scene.png') + ',Scene.png',
                                HERE / 'gui/RogueWindow.cs', HERE / 'gui/Appearance.cs', HERE / 'gui/AppExclusions.cs'], cwd=work, check=True)
                payload.write(work / 'RogueVPN.exe', 'RogueVPN.exe')
        digest = hashlib.sha256((work / 'files.zip').read_bytes()).hexdigest()
        (work / 'Payload.cs').write_text('internal static class Payload { public const string Hash = "' +
                                         digest + '"; }\n', encoding='ascii')
        subprocess.run([*flags, '/r:System.IO.Compression.dll', '/r:Microsoft.CSharp.dll',
                        '/resource:files.zip,files.zip', '/out:RogueVPN-Setup.exe',
                        HERE / 'gui/Setup.cs', 'Payload.cs'], cwd=work, check=True)
        data = (work / 'RogueVPN-Setup.exe').read_bytes()
        output.parent.mkdir(exist_ok=True, parents=True)
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as temp:
            temp.write(data)
        os.replace(temp.name, output)
        print(output, hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', required=True, type=Path)
    parser.add_argument('--output', type=Path, default=HERE.parents[1] / 'dist/RogueVPN-Setup-x64.exe')
    args = parser.parse_args()
    build(args.archive, args.output)
