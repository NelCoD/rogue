import unittest
from udp_net import isolation


class IsolationTests(unittest.TestCase):
    def config(self):
        image='sha256:'+'a'*64
        services={}
        for name,networks in isolation.EXPECTED.items():
            services[name]={'image':image,'pull_policy':'never','read_only':True,'cap_drop':['ALL'],
                            'command':['python','/lab/isolation_roles.py',isolation.COMMANDS[name]],
                            'networks':{n:{} for n in networks},
                            'volumes':[{'type':'bind','source':str(isolation.ROLES),'target':'/lab/isolation_roles.py','read_only':True}]}
        return image,{'services':services,'networks':{n:{'internal':True} for n in ('front','back','outside')}}

    def test_rejects_published_ports_external_network_or_host_mode(self):
        image,config=self.config(); isolation.verify_config(config,image)
        for key,value in [('ports',['41993:41993/udp']),('network_mode','host'),('privileged',True),('cap_add',['NET_ADMIN']),('entrypoint',['/bin/sh'])]:
            config['services']['client'][key]=value
            with self.subTest(key=key),self.assertRaises(RuntimeError): isolation.verify_config(config,image)
            del config['services']['client'][key]
        config['networks']['front']['internal']=False
        with self.assertRaises(RuntimeError): isolation.verify_config(config,image)

    def test_negative_results_require_live_positive_controls(self):
        probes={'through_proxy':'response','outside_control':'response','direct_server':'timeout','direct_outside':'socket_error'}
        self.assertEqual(isolation.assessment(probes,False,False),'pass')
        self.assertEqual(isolation.assessment(dict(probes,through_proxy='timeout'),False,False),'inconclusive')
        self.assertEqual(isolation.assessment(probes,True,False),'fail')
        self.assertEqual(isolation.assessment(dict(probes,direct_outside='response'),False,False),'fail')

    def test_route_inspection_does_not_treat_missing_data_as_no_route(self):
        self.assertIsNone(isolation.ipv4_default_route(None))
        self.assertFalse(isolation.ipv4_default_route('Iface Destination Gateway Flags\neth0 001000AC 00000000 0001'))
        self.assertTrue(isolation.ipv4_default_route('Iface Destination Gateway Flags\neth0 00000000 010000AC 0003'))
        self.assertIsNone(isolation.ipv4_default_route('Iface Destination Gateway Flags\neth0 00000000 010000AC badflags'))


if __name__=='__main__': unittest.main()
