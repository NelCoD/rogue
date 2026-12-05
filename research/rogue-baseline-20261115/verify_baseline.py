#!/usr/bin/env python3
"""Verify this baseline's manifest, files, source identity and OCI archives."""
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import tarfile

ROOT=Path(__file__).resolve().parent
SHA256=re.compile(r'^sha256:[0-9a-f]{64}$')


def digest_file(path):
    digest=hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''): digest.update(chunk)
    return digest.hexdigest()


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()


def verify_oci(path,expected):
    if not SHA256.fullmatch(expected): raise ValueError('invalid OCI identity')
    with tarfile.open(path,'r') as tar:
        index=json.load(tar.extractfile('index.json'))
        descriptors=[x for x in index.get('manifests',[]) if x.get('digest')==expected]
        if len(descriptors)!=1: raise ValueError('missing or ambiguous OCI manifest')
        def read_blob(descriptor,retain=False):
            digest=descriptor.get('digest','')
            if not SHA256.fullmatch(digest): raise ValueError('invalid OCI blob digest')
            member=tar.getmember('blobs/sha256/'+digest[7:])
            if not member.isfile() or member.size!=descriptor.get('size'): raise ValueError('OCI blob size mismatch')
            stream=tar.extractfile(member); h=hashlib.sha256(); parts=[]
            for chunk in iter(lambda:stream.read(1024*1024),b''):
                h.update(chunk)
                if retain: parts.append(chunk)
            if h.hexdigest()!=digest[7:]: raise ValueError('OCI blob digest mismatch')
            return b''.join(parts)
        manifest=json.loads(read_blob(descriptors[0],True))
        read_blob(manifest['config'])
        for layer in manifest['layers']: read_blob(layer)


def verify():
    manifest_path=ROOT/'manifest.json'; digest_path=ROOT/'manifest.sha256'
    expected=digest_path.read_text().strip().split()
    if len(expected)!=2 or expected[1]!='manifest.json' or digest_file(manifest_path)!=expected[0]:
        raise ValueError('manifest digest mismatch')
    manifest=json.loads(manifest_path.read_text()); entries=manifest['files']
    names=[entry['path'] for entry in entries]
    if len(names)!=len(set(names)) or names!=sorted(names): raise ValueError('invalid file inventory')
    # Only the two files at the snapshot root are excluded, not nested reports
    # named manifest.json.
    actual=[]
    for path in ROOT.rglob('*'):
        if path.is_symlink(): raise ValueError('snapshot contains symlink')
        if path.is_file() and path not in (manifest_path,digest_path): actual.append(path.relative_to(ROOT).as_posix())
    if sorted(actual)!=names: raise ValueError('missing or additional files')
    for entry in entries:
        path=(ROOT/entry['path']).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file(): raise ValueError('invalid inventory path')
        info=path.stat()
        if (info.st_size!=entry['bytes'] or stat.S_IMODE(info.st_mode)!=entry['mode'] or
                digest_file(path)!=entry['sha256']): raise ValueError('file mismatch: '+entry['path'])
    source=[entry for entry in entries if entry['path'].startswith('source/')]
    if hashlib.sha256(canonical(source)).hexdigest()!=manifest['identity']['source_tree_sha256']:
        raise ValueError('source tree identity mismatch')
    profile=json.loads((ROOT/'profile.json').read_text())
    identity={'source_tree_sha256':manifest['identity']['source_tree_sha256'],
              'images':profile['images'],'rogue_selective_scenario':profile['rogue_selective_scenario']}
    if identity!=manifest['identity'] or 'rogue-baseline-'+hashlib.sha256(canonical(identity)).hexdigest()[:16]!=manifest['baseline_id']:
        raise ValueError('baseline identity mismatch')
    for name,image_id in profile['images'].items(): verify_oci(ROOT/'images'/(name+'.tar'),image_id)
    return {'status':'pass','baseline_id':manifest['baseline_id'],'files':len(entries),
            'source_tree_sha256':identity['source_tree_sha256'],'images_verified':len(profile['images'])}


if __name__=='__main__':
    try: print(json.dumps(verify(),indent=2))
    except (OSError,ValueError,KeyError,TypeError,tarfile.TarError) as exc:
        print('baseline verification failed: '+str(exc),file=sys.stderr); sys.exit(1)
