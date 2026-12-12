"""Guest-side driver for the disposable, isolated Wintun flow test."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import console as trial
import machine
from media import iso


def run():
    disk=machine.DISK
    if os.environ.get('ROGUE_DISPOSABLE_TRIAL')!='1' or disk!=Path('/scratch/win11-verified'):
        raise RuntimeError('expected the isolated overlay')
    seed=Path('/disk/win11-verified')
    (machine.MEDIA/'windows11.iso').symlink_to('/input/windows11.iso')
    shutil.copytree(seed/'clean',disk/'current')
    subprocess.run(['qemu-img','create','-q','-f','qcow2','-F','qcow2','-b',
                    str(seed/'base.qcow2'),str(disk/'trial.qcow2')],check=True)
    trial.refresh_console()
    # This directory is an in-memory mount. No credentials in the report.
    files=('flow-test.exe','wintun.dll','profile.json','ca.crt','peer.crt','peer.key')
    entries={n:Path('/probe')/n for n in files}
    if Path('/sensor.exe').is_file():
        entries['sensor.exe']=Path('/sensor.exe')
    if Path('/betty.msi').is_file():
        entries['betty.msi']=Path('/betty.msi')
    iso(machine.MEDIA/'package.iso','ROGUEFLOW',entries)
    trial.run_machine('launch','trial')
    info=trial.wait_guest()
    if info['installed'] or not info['setup_finished'] or not info['secure_boot']:
        raise RuntimeError('expected clean guest with Secure Boot')
    result=trial.guest('flow-qa',210)
    if result['sha256'].lower()!=hashlib.sha256(Path('/probe/flow-test.exe').read_bytes()).hexdigest():
        raise ValueError('incorrect test executable in guest')
    print('FLOW_RESULT '+json.dumps(dict(build=info['build'],secure_boot=info['secure_boot'],**result)),flush=True)
    trial.guest('shutdown',20)


if __name__=='__main__':
    run()
