import unittest
import json
import tempfile
from pathlib import Path
from observer import direction
from run import check_counters, build_spec
from awg_lab.prepare import compose_spec


class ObserverTests(unittest.TestCase):
    def test_only_fixed_peer_endpoints_are_accepted(self):
        client=('10.249.142.2',51821); server=('10.249.143.3',51820)
        self.assertEqual(direction('front',client,client,server),'client_to_server')
        self.assertEqual(direction('back',server,client,server),'server_to_client')
        self.assertIsNone(direction('back',client,client,server))
        self.assertIsNone(direction('front',('10.249.142.2',1),client,server))
        self.assertIsNone(direction('front',server,client,server))

    def test_counters_require_observed_drops_and_consistent_accounting(self):
        def counts(received,forwarded,dropped):
            return {'received':received,'forwarded':forwarded,'dropped':dropped,'send_errors':0,'bytes':received*100}
        record={'event':'stopped','mode':'drop','directions':{
            'client_to_server':counts(3,0,3),'server_to_client':counts(0,0,0)}}
        self.assertTrue(check_counters('drop',record))
        record['directions']['client_to_server']=counts(0,0,0)
        self.assertFalse(check_counters('drop',record))
        record['directions']['client_to_server']=counts(3,1,3)
        self.assertFalse(check_counters('drop',record))
        record={'event':'stopped','mode':'pass','directions':{
            'client_to_server':counts(3,3,0),'server_to_client':counts(2,2,0)}}
        self.assertTrue(check_counters('pass',record))
        record['directions']['server_to_client']=counts(0,0,0)
        self.assertFalse(check_counters('pass',record))

    def test_control_uses_internal_separate_networks_without_privileges(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            spec=compose_spec(root,'10.249','sha256:'+'a'*64,'sha256:'+'b'*64)
            (root/'compose.json').write_text(json.dumps(spec))
            spec=build_spec(root,'drop',True)
            client=spec['services']['udp_control_client']; server=spec['services']['udp_control_server']
            self.assertEqual(set(client['networks']),{'front'})
            self.assertEqual(set(server['networks']),{'back'})
            for service in (client,server):
                self.assertEqual(service['cap_drop'],['ALL'])
                self.assertNotIn('cap_add',service)
                self.assertNotIn('ports',service)
            self.assertEqual(spec['services']['observer']['environment']['AWG_DPI_CONTROL'],'1')


if __name__ == '__main__':
    unittest.main()
