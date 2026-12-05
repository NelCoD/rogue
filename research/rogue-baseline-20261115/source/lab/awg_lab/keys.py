#!/usr/bin/env python3
"""Create two disposable test keypairs with the local OpenSSL X25519 provider.

Keys are never printed. This tool does not create a tunnel or contact a network.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess


PRIVATE_PREFIX=bytes.fromhex('302e020100300506032b656e04220420')
PUBLIC_PREFIX=bytes.fromhex('302a300506032b656e032100')


def generate_pair():
    private=subprocess.run(['openssl','genpkey','-algorithm','X25519','-outform','DER'],
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=10).stdout
    if len(private)!=len(PRIVATE_PREFIX)+32 or not private.startswith(PRIVATE_PREFIX):
        raise RuntimeError('unexpected OpenSSL private key encoding')
    public=subprocess.run(['openssl','pkey','-inform','DER','-pubout','-outform','DER'],input=private,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=10).stdout
    if len(public)!=len(PUBLIC_PREFIX)+32 or not public.startswith(PUBLIC_PREFIX):
        raise RuntimeError('unexpected OpenSSL public key encoding')
    return private[len(PRIVATE_PREFIX):],public[len(PUBLIC_PREFIX):]


def generate(target):
    target=Path(target).absolute(); target.mkdir(mode=0o700,parents=False,exist_ok=False)
    try:
        for role in ('client','server'):
            private,public=generate_pair()
            for suffix,data in (('key',private),('pub',public)):
                fd=os.open(target/(role+'.'+suffix),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as f: f.write(base64.b64encode(data)+b'\n')
        return target
    except BaseException:
        shutil.rmtree(target)
        raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target',type=Path,required=True,help='new private directory')
    args=parser.parse_args()
    try: path=generate(args.target)
    except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
        parser.exit(1,'key generation failed: '+type(exc).__name__+'\n')
    print(json.dumps({'status':'generated','directory':str(path),
        'note':'local test keys; protect this directory and remove it after use'}))
    return 0


if __name__=='__main__':raise SystemExit(main())
