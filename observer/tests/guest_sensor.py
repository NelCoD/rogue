"""Optional integration test inside the disposable Windows acceptance guest only."""
import json
import os
from pathlib import Path
import threading
import time
import struct

import sensor
import pktmon
from history import analyze, reviews


def run():
    stop = threading.Event()
    ready, finished, errors = [], [], []
    selection = []
    select = pktmon.choose_source

    def checked(blob, base, name, guid, mac):
        try:
            return select(blob, base, name, guid, mac)
        except ValueError:
            n = struct.unpack_from('<I', blob)[0]
            starts = sorted(p-base for p, in struct.iter_unpack('<Q', blob[8:8+min(n,12)*8]))
            for start, end in zip(starts, starts[1:]+[len(blob)]):
                row = blob[start:end]
                selection.append([len(row), row.find(guid), row.find(mac),
                                  row.find(name.encode('utf-16le')), row[-26:-16].hex()])
            raise

    pktmon.choose_source = checked

    def report(kind, data):
        if kind == 'ready':
            ready.append(True)
        elif kind == 'final' and data['packets']:
            rows = analyze(data)
            finished.append(dict(sent=data['sent'], received=data['received'], flows=data['flows'],
                                 samples=data['samples'], reviews=reviews(rows), invalid=data['invalid'],
                                 rtt_ms=data['rtt_ms'], missed=data['missed'], offloaded=data['offloaded'],
                                 unknown_length=data['unknown_length'], estimated=data['estimated']))

    def observe(address):
        try:
            sensor.collect(address, '10.245.3.2', stop, report)
        except Exception as exc:
            errors.append(str(exc)[:180])
            stop.set()

    workers = [threading.Thread(target=observe, args=(ip,)) for _, ip in sensor.adapters()
               if ip.startswith(('192.168.201.', '192.168.202.'))]
    if len(workers) != 2:
        raise RuntimeError('expected both QA uplinks')
    for thread in workers:
        thread.start()
    until = time.monotonic() + 150
    while not stop.wait(.15) and time.monotonic() < until:
        if len(ready) == 2 and not Path('ready').exists():
            Path('ready').touch()
        if Path('finish').exists():
            break
    stop.set()
    for thread in workers:
        thread.join()
    return dict(windows=finished, errors=errors, selection=selection)


if __name__ == '__main__' and os.environ.get('COMPUTERNAME') == 'ROGUE-QA':
    try:
        result = run()
    except Exception as exc:
        result = dict(errors=[str(exc)[:180]])
    Path('measurement.json').write_text(json.dumps(result), encoding='ascii')
