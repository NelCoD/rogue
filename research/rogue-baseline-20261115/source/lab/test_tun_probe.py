import copy
import subprocess
import unittest

import tun_probe


class TunProbeTests(unittest.TestCase):
    def fixtures(self):
        base={'status':'observed','namespace':'net:[1]','cap_eff':'0',
              'interfaces_before':['lo','gre0'],'interfaces_up_before':['lo'],
              'default_route':False,'device_exists':False,'stage':'open',
              'errno':2,'created':False,'removed_after_close':None}
        absent=copy.deepcopy(base)
        nocap={**base,'device_exists':True,'device_char':True,'device_major_minor':[10,200],
               'stage':'ioctl','errno':1}
        good={**nocap,'cap_eff':'1000','errno':None,'created':True,'removed_after_close':True,
              'interfaces_open':['lo','labtun0']}
        anchor={**good,'namespace':'net:[2]','removed_after_close':None,'alive_when_peer_observed':True}
        return absent,nocap,good,anchor

    def test_actual_expected_evidence(self):
        self.assertEqual(tun_probe.assess(*self.fixtures()),'pass')

    def test_negative_controls_cannot_be_mistaken_for_positive(self):
        absent,nocap,good,anchor=self.fixtures()
        variants=[(absent,{**nocap,'errno':2},good,anchor),
                  (absent,nocap,{**good,'removed_after_close':False},anchor),
                  (absent,nocap,good,{**anchor,'namespace':absent['namespace']}),
                  (absent,nocap,good,{**anchor,'alive_when_peer_observed':False}),
                  (absent,nocap,good,{**anchor,'cap_eff':'3000'}),
                  (absent,nocap,good,{**anchor,'interfaces_up_before':['lo','eth0']}),
                  (absent,nocap,{**good,'cap_eff':'3000'},anchor)]
        for args in variants:
            with self.subTest(args=args): self.assertEqual(tun_probe.assess(*args),'fail')

    def test_setup_failure_is_inconclusive(self):
        absent,nocap,good,anchor=self.fixtures()
        self.assertEqual(tun_probe.assess(absent,{'status':'setup_error'},good,anchor),'inconclusive')
        self.assertEqual(tun_probe.assess(absent,{'status':'invalid_output'},good,anchor),'fail')

    def test_containers_use_no_network_and_narrow_privileges(self):
        args=tun_probe.options('sha256:abc','unique',True,True)
        self.assertEqual(args[args.index('--network')+1],'none')
        self.assertEqual(args[args.index('--cap-drop')+1],'ALL')
        self.assertEqual(args[args.index('--cap-add')+1],'NET_ADMIN')
        self.assertNotIn('--privileged',args)
        self.assertNotIn('--volume',args)
        self.assertEqual(args[args.index('--device')+1],'/dev/net/tun:/dev/net/tun:rw')

    def test_bad_process_output_is_never_observation(self):
        self.assertEqual(tun_probe.parse(subprocess.CompletedProcess([],1,'',''))['status'],'setup_error')
        self.assertEqual(tun_probe.parse(subprocess.CompletedProcess([],0,'{',''))['status'],'invalid_output')


if __name__=='__main__':unittest.main()
