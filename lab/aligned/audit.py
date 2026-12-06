#!/usr/bin/env python3
"""Audit the recorded aligned dataset, source hashes and reproduced analysis."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys

LAB=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(LAB))
from aligned import analyze


def source_matches(path, expected):
    """Accept a Git CRLF checkout of an LF source, never arbitrary whitespace edits."""
    data = path.read_bytes()
    return (hashlib.sha256(data).hexdigest() == expected or
            (b'\r\n' in data and hashlib.sha256(data.replace(b'\r\n', b'\n')).hexdigest() == expected))


def verify_sources(entries,overrides,errors,context):
    if not isinstance(entries, dict) or not entries:
        errors.append(context+': missing source hashes')
        return
    for name,expected in entries.items():
        path=overrides.get(name,LAB/name)
        if not path.is_file() or not source_matches(path,expected): errors.append(context+': source mismatch '+name)


def samples_match(rows, stored, root):
    """Compare report paths within the dataset, including pre-relocation paths."""
    if not isinstance(stored, list) or len(stored) != len(rows):
        return False
    # Older analyses mixed relative Xray paths and absolute manifest-child paths.
    # Each form must refer to a single original root and the same report beneath it.
    prefixes = {}
    root = root.resolve()
    for current, previous in zip(rows, stored):
        if not isinstance(previous, dict) or not isinstance(previous.get('source'), str):
            return False
        relative = Path(current['source']).resolve().relative_to(root)
        # A POSIX path with no drive is relative according to WindowsPath.
        original = PurePosixPath(previous['source'].replace('\\', '/'))
        depth = len(relative.parts)
        if '..' in original.parts or original.parts[-depth:] != relative.parts:
            return False
        prefix = original.parts[:-depth]
        if prefixes.setdefault(original.is_absolute(), prefix) != prefix:
            return False
        if previous != {**current, 'source': previous['source']}:
            return False
    return True


def audit(root):
    errors=[]
    common = {}
    for name in ('packet_capture.py', 'aligned/observer.py', 'aligned/capture.py'):
        archived = root/'source-final'/Path(name).name
        if archived.is_file():
            common[name] = archived
    for folder,archive in (('tunnels','source-initial'),('tunnels-extra','source-extra')):
        manifest=json.loads((root/folder/'manifest.json').read_text())
        overrides={'aligned/run_tunnels.py':root/archive/'run_tunnels.py',
                   'aligned/capture.py':root/'source-initial'/'capture.py',
                   'aligned/observer.py':root/'source-initial'/'observer.py'}
        verify_sources(manifest['source_sha256'],{**common, **overrides},errors,folder)
    h3=json.loads((root/'http3-checkpoint'/'manifest.json').read_text())
    verify_sources(h3['source_sha256'],common,errors,'http3')
    archived_runner = root/'source-final'/'xray_compare_run.py'
    runner = archived_runner if archived_runner.is_file() else LAB/'xray_compare'/'run.py'
    for name in ('xray-1.json','xray-2.json'):
        report=json.loads((root/name).read_text())
        if not source_matches(runner,report['runner_sha256']): errors.append(name+': runner mismatch')
        verify_sources(report['aligned']['source_sha256'],common,errors,name)
    rows=analyze.load_xray([root/'xray-1.json',root/'xray-2.json'])
    for folder in ('tunnels','tunnels-extra'): rows+=analyze.load_manifest(root/folder/'manifest.json','tunnels')
    rows+=analyze.load_manifest(root/'http3-checkpoint'/'manifest.json','http3')
    fresh=analyze.analyze(rows); stored=json.loads((root/'analysis.json').read_text())
    if not samples_match(fresh['samples'], stored.get('samples'), root):
        errors.append('analysis mismatch: samples')
    if not source_matches(Path(analyze.__file__), stored.get('analysis_source_sha256')):
        errors.append('analysis mismatch: analysis_source_sha256')
    for field in ('schema','comparisons','prior_rogue_rule','scenario_sha256'):
        if fresh.get(field)!=stored.get(field): errors.append('analysis mismatch: '+field)
    return {'status':'pass' if not errors else 'fail','samples':len(rows),'errors':errors}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--dataset',type=Path,required=True); args=p.parse_args()
    result=audit(args.dataset); print(json.dumps(result,ensure_ascii=False)); return 0 if result['status']=='pass' else 1


if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,KeyError) as exc:
        print(json.dumps({'status':'fail','error':str(exc)},ensure_ascii=False),file=sys.stderr); sys.exit(1)
