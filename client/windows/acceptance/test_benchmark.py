import unittest

from vm.bench_summary import phases, summary


def run(mode, pair, download):
    return dict(mode=mode, pair=pair, client_ms=3001, wall_s=3.5, disconnect_s=1,
                down_mbps=download, up_mbps=80, udp_median_ms=1, udp_p95_ms=2,
                timeline_us=[["dial", 300], ["retry", 600], ["dial", 2000600], ["connected", 3001000]])


class BenchmarkSummaryTest(unittest.TestCase):
    def test_direct_control_has_no_connection_time(self):
        native = dict(mode="native", pair=1, down_mbps=200, up_mbps=100, udp_median_ms=1, udp_p95_ms=2)
        result = summary(dict(target="direct-rate", outcome="passed", disconnected=True, rounds=1,
                              samples=[run("ru-direct", 1, 120), native]))
        self.assertEqual(result["paired_change_pct"]["down_mbps"], -40)
        self.assertNotIn("client_ms", result["native"])
        self.assertIn("client_ms", result["ru-direct"])

    def test_uses_matched_pairs_and_keeps_retry_time(self):
        rows = [run("ru-direct", 1, 50), run("full", 1, 100),
                run("full", 2, 200), run("ru-direct", 2, 220)]
        result = summary(dict(outcome="passed", disconnected=True, rounds=2, samples=rows))
        self.assertEqual(result["paired_change_pct"]["down_mbps"], -20)
        self.assertEqual(result["ru-direct"]["phase_median_ms"]["dial"], 2000.3)

    def test_reject_partial_data(self):
        for rows in [[], [run("full", 1, 1)], [run("full", 1, 1)] * 2]:
            with self.assertRaises(ValueError):
                summary(dict(outcome="passed", disconnected=True, rounds=1, samples=rows))
        for events in [[], [["init", 10]], [["init", 20], ["connected", 1]]]:
            with self.assertRaises(ValueError):
                phases(dict(timeline_us=events, client_ms=.001))
