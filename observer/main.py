"""Observer entry point. --self-test uses an isolated folder and never starts capture."""
from pathlib import Path
import sys
import time


def self_test():
    import gzip
    import json
    import tempfile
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
        window = sensor.Window('192.0.2.1').snapshot(time.monotonic_ns())
        window.update(peers=[cases[0][2]], packets=12, samples=12, flows=2)
        app.label_value = 'QA'
        app.display(window, True)
        app.show(1)
        app.history.selection_set('1')
        app.replay()
        app.show(2)
        root.update_idletasks()
        if (len(analyze(app.store.replay(1))) != 1 or len(app.nodes.get_children()) != 1
                or len(app.comparison.get_children()) != 1):
            raise ValueError('history or UI failure')
        app.close()


if __name__ == '__main__':
    if sys.argv[1:] == ['--self-test']:
        self_test()
    else:
        from ui import run
        run()
