import unittest

import udp_benchmark


def sample():
    direction = {'received': 2, 'simulated_drops': 0, 'queue_drops': 0, 'forwarded': 2, 'send_errors': 0}
    return {'send_errors': 0, 'server_echo_errors': 0, 'corrupt_responses': 0,
            'duplicate_responses': 0, 'unexpected_datagrams': 0, 'unanswered': 0,
            'server_reorder_events': 0,
            'proxy': {'ignored_unexpected_source': 0, 'pending_at_stop': {'client_to_server': 0, 'server_to_client': 0},
                      'directions': {'client_to_server': dict(direction), 'server_to_client': dict(direction)}}}


class AssessmentTests(unittest.TestCase):
    def test_timeout_is_not_attributed_to_simulated_drop(self):
        result = sample()
        result['unanswered'] = 1
        assessment = udp_benchmark.assess('baseline', result)
        self.assertEqual(assessment['status'], 'fail')
        self.assertIn('missing response without configured loss', assessment['failures'])
        self.assertEqual(udp_benchmark.assess('loss', result)['status'], 'inconclusive')

    def test_loss_scenario_requires_actual_simulated_drop_and_unanswered_request(self):
        result = sample()
        direction = result['proxy']['directions']['client_to_server']
        direction['simulated_drops'] = 1
        direction['forwarded'] = 1
        self.assertEqual(udp_benchmark.assess('loss', result)['status'], 'fail')
        result['unanswered'] = 1
        self.assertEqual(udp_benchmark.assess('loss', result)['status'], 'pass')

    def test_corruption_and_accounting_mismatch_fail(self):
        result = sample()
        result['corrupt_responses'] = 1
        result['proxy']['directions']['server_to_client']['received'] = 9
        assessment = udp_benchmark.assess('delay', result)
        self.assertEqual(assessment['status'], 'fail')
        self.assertEqual(len(assessment['failures']), 2)

    def test_missing_reorder_is_inconclusive_and_payload_has_sequence(self):
        self.assertEqual(udp_benchmark.assess('reorder', sample())['status'], 'inconclusive')
        first = udp_benchmark.payload(5, 1)
        self.assertEqual(first, udp_benchmark.payload(5, 1))
        self.assertNotEqual(first, udp_benchmark.payload(5, 2))
        self.assertEqual(len(first), 36)

    def test_percentile_nearest_rank(self):
        self.assertIsNone(udp_benchmark.percentile([], 95))
        self.assertEqual(udp_benchmark.percentile(list(range(1, 21)), 95), 19)


class LoopbackAcceptanceTests(unittest.TestCase):
    def test_profiles_and_verified_data(self):
        for name in udp_benchmark.PROFILES:
            with self.subTest(profile=name):
                result = udp_benchmark.run_profile(name, 20261114, 40, 1, .5)
                self.assertNotEqual(result['acceptance']['status'], 'fail', result)
                self.assertEqual(result['valid_responses'] + result['unanswered'], result['sent'])
                self.assertEqual(result['verified_response_body_bytes'], 32 * result['valid_responses'])
                self.assertEqual(result['rtt_ms']['n'], result['valid_responses'])
                if name != 'loss':
                    self.assertEqual(result['valid_responses'], 40)
                    self.assertEqual(result['unanswered'], 0)


if __name__ == '__main__':
    unittest.main()
