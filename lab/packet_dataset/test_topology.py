import tempfile
import unittest
from pathlib import Path

import run_controls


class ControlTopologyTests(unittest.TestCase):
    def test_controls_are_separated_by_fixed_udp_observer(self):
        with tempfile.TemporaryDirectory() as directory:
            spec=run_controls.compose_doc('10.249','lab-image','quic-image',Path(directory),'quic')
        services=spec['services']
        self.assertEqual(set(services['client']['networks']),{'front'})
        self.assertEqual(set(services['server']['networks']),{'back'})
        self.assertEqual(set(services['observer']['networks']),{'front','back'})
        self.assertTrue(all(n['internal'] for n in spec['networks'].values()))
        for service in services.values():
            self.assertEqual(service['cap_drop'],['ALL'])
            self.assertNotIn('cap_add',service)
            self.assertNotIn('ports',service)
            self.assertTrue(service['read_only'])


if __name__=='__main__': unittest.main()
