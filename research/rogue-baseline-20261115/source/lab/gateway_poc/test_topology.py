import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('gateway_runner',Path(__file__).with_name('run.py'))
runner=importlib.util.module_from_spec(spec); spec.loader.exec_module(runner)

class LocalIsolationTests(unittest.TestCase):
    def setUp(self): self.doc=runner.compose_doc('sha256:'+'1'*64,Path('/tmp/test-only'),'10.251')
    def test_networks_internal_no_published_ports_or_privileged(self):
        self.assertEqual(set(self.doc['networks']),{'appnet','underlay','resourcenet'})
        self.assertTrue(all(network['internal'] is True for network in self.doc['networks'].values()))
        for service in self.doc['services'].values():
            self.assertNotIn('ports',service); self.assertNotIn('privileged',service)
            self.assertEqual(service['cap_drop'],['ALL']); self.assertTrue(service['read_only'])
    def test_only_gateways_have_tun_and_app_resource_have_no_caps(self):
        services=self.doc['services']
        for role in ('client','server'):
            self.assertEqual(services[role]['cap_add'],['NET_ADMIN'])
            self.assertEqual(services[role]['devices'],['/dev/net/tun:/dev/net/tun:rw'])
        for role in ('app','resource','trap'):
            self.assertNotIn('devices',services[role]); self.assertNotIn('cap_add',services[role])
        for role in ('app_setup','resource_setup'):
            self.assertEqual(services[role]['cap_add'],['NET_ADMIN']); self.assertNotIn('devices',services[role])
    def test_app_and_resource_have_no_shared_network(self):
        services=self.doc['services']
        self.assertEqual(set(services['app']['networks']),{'appnet'})
        self.assertEqual(set(services['resource']['networks']),{'resourcenet'})
        self.assertEqual(set(services['client']['networks']),{'appnet','underlay'})
        self.assertEqual(set(services['server']['networks']),{'underlay','resourcenet'})

if __name__=='__main__': unittest.main()
