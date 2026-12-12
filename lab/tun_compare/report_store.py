"""Read TUN measurements from a working directory or its sealed reports.zip."""
import json
from pathlib import PurePosixPath
from zipfile import ZipFile


# Source names inside sealed reports are historical identifiers. Resolve
# them only for lookup, without rewriting the report or opening these paths.
def source_key(sources, path):
    if path not in sources:
        if path.startswith('client/core/'):
            return 'client/windows/' + PurePosixPath(path).name
        if path == 'lab/vps_server/desktop_fixture.py':
            return 'client/windows/acceptance/desktop_fixture.py'
    return path


def read_bytes(path):
    """Preserve the original report paths. No extraction, including socket logs."""
    # A repeat may have its own subdirectory within a cycle.
    for root in (path.parent, path.parent.parent):
        archive = root / 'reports.zip'
        if archive.is_file():
            name = path.relative_to(root).as_posix()
            with ZipFile(archive) as z:
                count = z.namelist().count(name)
                if count > 1 or (count and path.exists()):
                    raise ValueError('ambiguous report ' + str(path))
                if count:
                    return z.read(name)
            break
    return path.read_bytes()


def read_report(path):
    return json.loads(read_bytes(path))


def report_paths(folder, pattern):
    """List one level only, keeping repeat runs out of the primary comparison."""
    archive = folder / 'reports.zip'
    if not archive.is_file():
        return sorted(folder.glob(pattern))
    if any(folder.glob(pattern)):
        raise ValueError('mixed loose and archived reports in ' + str(folder))
    with ZipFile(archive) as z:
        names = [n for n in z.namelist() if '/' not in n and '\\' not in n
                 and ':' not in n and PurePosixPath(n).match(pattern)]
    if len(set(names)) != len(names):
        raise ValueError('duplicate report in ' + str(archive))
    return sorted(folder / n for n in names)
