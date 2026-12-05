import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run


class TopologyTests(unittest.TestCase):
    def test_client_and_server_are_separated_by_observer(self):
        spec = run.compose_doc('image', Path('/tmp/keys'), '10.249', 'block')
        services = spec['services']
        self.assertNotIn('back', services['client']['networks'])
        self.assertNotIn('front', services['server']['networks'])
        self.assertEqual(services['observer']['networks']['front']['aliases'], ['server'])
        self.assertEqual(services['server']['networks']['back']['aliases'], ['vpn-target'])
        self.assertEqual(set(services['observer']['networks']), {'front', 'back'})
        self.assertTrue(all(net['internal'] for net in spec['networks'].values()))
        self.assertFalse(any(svc.get('ports') for svc in services.values()))
        self.assertNotIn('cap_add', services['observer'])
        self.assertNotIn('devices', services['observer'])
        self.assertEqual(services['observer']['environment']['DPI_MODE'], 'block')

    def test_tunnel_state_never_calls_failed_setup_warm(self):
        self.assertEqual(run.measured_tunnel_state([{'event':'error'}]),'tunnel_not_established')
        self.assertEqual(run.measured_tunnel_state([{'event':'authenticated'}]),'warm_tunnel_tcp_session')
        self.assertEqual(run.measured_tunnel_state([]),'unknown')


if __name__ == '__main__':
    unittest.main()
