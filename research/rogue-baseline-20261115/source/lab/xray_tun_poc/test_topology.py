import json
import argparse
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import run
import nft_setup


class TopologyTests(unittest.TestCase):
    def test_only_fixed_tcp_udp_destinations_are_routed_to_allow_outbound(self):
        server,client=run.configs('10.249','f1fc3605-1c21-4e8b-966d-bc5187505df0')
        rules=server['routing']['rules']
        self.assertEqual([(r['network'],r['ip'],r['port'],r['outboundTag']) for r in rules],
                         [('tcp',['10.249.3.3/32'],'11000','allowed'),('udp',['10.249.3.3/32'],'12000','allowed')])
        self.assertEqual(server['outbounds'][0]['protocol'],'blackhole')
        self.assertEqual(client['inbounds'][0]['protocol'],'tun')
        self.assertEqual(client['outbounds'][0]['streamSettings']['tlsSettings']['allowInsecure'],False)
        self.assertNotIn('autoSystemRoutingTable',client['inbounds'][0]['settings'])

    def test_networks_are_internal_and_capabilities_are_scoped(self):
        spec=run.compose_doc('lab-image','xray-image',Path('/tmp/example'),'10.249')
        self.assertTrue(all(n['internal'] for n in spec['networks'].values()))
        self.assertEqual(spec['services']['app']['cap_drop'],['ALL'])
        self.assertNotIn('cap_add',spec['services']['app'])
        self.assertEqual(spec['services']['client']['cap_add'],['NET_ADMIN'])
        self.assertNotIn('cap_add',spec['services']['server'])
        self.assertEqual(spec['services']['client_setup']['network_mode'],'service:client')
        self.assertNotIn('ports',json.dumps(spec))
    def test_snat_rules_reject_nonprivate_or_overlapping_prefix(self):
        for prefix in ('8.8','10.253','10.1.2','10.01'):
            with self.subTest(prefix=prefix),self.assertRaises(ValueError): nft_setup.rules(prefix)
        self.assertGreater(len(nft_setup.rules('10.249')),3)
    def test_temporary_directory_is_removed_if_report_creation_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'private'; root.mkdir()
            args=argparse.Namespace(lab_image='lab',xray_image='xray',prefix='10.249',output=Path(directory)/'new.json',fault_after_start=False)
            real_open=os.open
            def fail_report(path,*a,**kw):
                if path==args.output: raise PermissionError('report denied')
                return real_open(path,*a,**kw)
            with patch.object(run,'local_docker'),patch.object(run,'ensure_image'),patch.object(run,'ensure_subnets'), \
                 patch.object(run,'ensure_project_unused'),patch.object(run.tempfile,'mkdtemp',return_value=str(root)), \
                 patch.object(run.os,'open',side_effect=fail_report):
                with self.assertRaises(PermissionError): run.run(args)
            self.assertFalse(root.exists())


if __name__=='__main__': unittest.main()
