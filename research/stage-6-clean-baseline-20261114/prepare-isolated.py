"""Create an isolated, address-remapped copy; never copy state or credentials."""
import pathlib
import shutil
import sys

root = pathlib.Path(__file__).resolve().parents[2]
target = pathlib.Path(sys.argv[1])
target.mkdir(mode=0o700, parents=True, exist_ok=False)
for name in ('Dockerfile', 'requirements.txt', 'compose.yaml', 'lab.sh', '.dockerignore'):
    shutil.copy2(root / name, target / name)
shutil.copytree(root / 'lab', target / 'lab', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
shutil.copytree(root / 'wheelhouse', target / 'wheelhouse')
for path in [target / 'compose.yaml', target / 'lab.sh', *sorted((target / 'lab').glob('*.py')), target / 'lab/index.html']:
    text = path.read_text()
    text = text.replace('172.29.', '172.30.').replace('8765', '18765').replace('rogue-vpn-lab', 'rogue-vpn-stage6-isolated')
    path.write_text(text)
for name in ('health', 'dpi', 'client', 'results'):
    (target / 'state' / name).mkdir(parents=True, mode=0o700)
services = ('app', 'client', 'dpi', 'relay', 'relay_backup', 'exit', 'control', 'https', 'dashboard')
(target / 'clean-image.yaml').write_text('services:\n' + ''.join(
    f'  {name}:\n    image: rogue-vpn-stage6-isolated:20261114\n' for name in services))
print(target)
