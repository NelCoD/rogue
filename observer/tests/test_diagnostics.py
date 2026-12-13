import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import diagnostics


class DiagnosticWindowsTest(unittest.TestCase):
    def test_minutes_legacy_and_interval_boundaries(self):
        sid = "a" * 32
        ts = "2026-01-01T00:01:10.000Z"
        start = 1767225600

        def row(component, name, key, **stats):
            return diagnostics.parse(json.dumps(dict(component=component, event=name,
                ts=ts, session_id=sid, **{key: stats})))

        legacy = row("client", "client_stats", "client_stats", interval_ms=900000, aborted_streams=402)
        self.assertEqual(legacy[-1], 900)
        self.assertIn("402", legacy[-2])
        window = dict(interval_ms=60000, end_unix_ms=(start+60)*1000)
        client = row("client", "client_minute", "client_minute_stats", **window,
                     flow_end={"main": {"aborted_reasons": {"local_cancel": 3, "private.example": 20}}})
        server = row("gateway", "session_minute", "minute_stats", **window,
                     parallel={"rtt_p95_us": 80000, "rtt_p99_us": 90000, "samples": 55},
                     flow_end={"parallel": {"target_write": 2}})
        self.assertIn("main локальная отмена 3", client[-2])
        self.assertNotIn("private.example", str(client))
        self.assertIn("parallel запись ресурсу 2", server[-2])
        self.assertIn("RTT p99", server[-2])
        self.assertIn("RTT p95", server[-2])
        self.assertIn("замеров RTT 55", server[-2])
        seen, sessions = diagnostics.match([client, server], dict(utc=start+1, seconds=20))
        self.assertEqual(sessions, {sid})
        self.assertEqual(len(seen), 2)
        for t in (start-60, start+60):
            self.assertEqual(diagnostics.match([client, server], dict(utc=t, seconds=60)), ([], set()))
