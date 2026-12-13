"""Observer entry point. --self-test uses an isolated folder and never starts capture."""
from pathlib import Path
import sys


def self_test():
    import gzip
    import json
    import struct
    import tempfile
    import time
    import tkinter as tk
    from ui import App, analyze, sensor
    from traffic_detection.endpoints import assess
    path = Path(__file__).parent / 'tests' / 'validation.json.gz'
    with gzip.open(path) as file:
        cases = json.load(file)
    if len(cases) != 23:
        raise ValueError('incomplete validation corpus')
    for scenario, source, sample, expected in cases:
        actual = assess(sample)
        if any(actual[k] != v for k, v in expected.items()):
            raise ValueError(f'validation mismatch for {scenario} / {source}')
    with tempfile.TemporaryDirectory() as temp:
        root = tk.Tk()
        root.withdraw()
        app = App(root, Path(temp) / 'test.db')
        sensor_window = sensor.Window('192.0.2.1', adapter='physical', purpose='gateway', start=0)
        # Feed three synthetic openings directly into the parser. No sockets or capture session.
        hello = bytes.fromhex('160301002d010000290303') + bytes(33) + bytes.fromhex('000213010100')
        for i in range(3):
            for step, (incoming, flags, payload) in enumerate(((False, 2, b''), (True, 18, b''),
                                                               (False, 16, hello), (True, 17, b''))):
                local, peer = (0xc0000201, 2000+i), (0xc6336402, 443)
                (src, sport), (dst, dport) = (peer, local) if incoming else (local, peer)
                ip = struct.pack('!BBHHHBBHII', 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, src, dst)
                tcp = struct.pack('!HHIIBBHHH', sport, dport, 1 if flags & 2 else 2, 2,
                                  0x50, flags, 1000, 0, 0)
                sensor_window.ingest(ip + tcp + payload, (10*i + step)*1_000_000)
        window = sensor_window.snapshot(30_000_000, boundary='stopped')
        if len(window['repetitions']) != 1 or window['repetitions'][0]['hellos'] != 3:
            raise ValueError('TLS or repetition detection failure')
        app.label_value = 'QA'
        app.time_base = window['utc']-time.monotonic()
        app.mark_kind.current(10)
        app.comment.insert(0, 'Проверка отметки')
        app.mark()
        app.display(window, True)
        app.show(1)
        app.history.selection_set('1')
        app.replay()
        app.show(2)
        app.show(3)
        app.calculate()
        for index in (0, 1, 2):
            app.book.select(index)
            app.render_tab()
        if (len(app.reports) != 1 or app.reports[0]['tcp']['hello'] != 3
                or app.reports[0]['marks'][0]['text'] != 'Проверка отметки'):
            raise ValueError('run analysis failure')
        app.book.select(1)
        app.render_tab()
        app.next_mark()
        root.update_idletasks()
        stored = app.store.list(1)[0]
        if (len(analyze(app.store.replay(1))) != 1 or len(app.nodes.get_children()) != 1
                or len(app.comparison.get_children()) != 1 or stored['eligible'] != 1
                or stored['adapter'] != 'physical' or stored['purpose'] != 'gateway'
                or stored['sensor'] != sensor.SENSOR_VERSION or stored['series_count'] != 1):
            raise ValueError('history or UI failure')
        app.keep.set(False)
        empty = sensor.Window('192.0.2.1', start=0)
        app.time_base = empty.utc-time.monotonic()
        app.mark_kind.current(0)
        app.mark()
        app.display(empty.snapshot(1_000_000_000, boundary='stopped'), True)
        if len(app.store.list(1)) != 1 or len(app.volatile[0]['marks']) != 1:
            raise ValueError('no-history failure')
        app.close()


if __name__ == '__main__':
    if sys.argv[1:] == ['--self-test']:
        self_test()
    else:
        import argparse
        from ui import run
        parser = argparse.ArgumentParser()
        parser.add_argument('--betty-port', type=int)
        parser.add_argument('--label', default='Betty')
        parser.add_argument('--no-history', action='store_true')
        run(**vars(parser.parse_args()))
