import copy
from pathlib import Path
import tempfile
import unittest

import awg_preflight as check


class AWGStaticPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.image='sha256:'+'a'*64
        self.config={'networks':{n:{'internal':True} for n in check.NETWORKS},'services':{}}
        for name, networks in check.ATTACHMENTS.items():
            is_awg=name in check.AWG_ROLES
            self.config['services'][name]={'image':self.image,'pull_policy':'never','read_only':True,
                'cap_drop':['ALL'],'security_opt':['no-new-privileges:true'],
                'cap_add':['NET_ADMIN'] if is_awg else [],
                'devices':[{'source':'/dev/net/tun','target':'/dev/net/tun','permissions':'rw'}] if is_awg else [],
                'networks':{n:None for n in networks},
                'volumes':[{'type':'bind','source':str(self.root/'config'),'target':'/config','read_only':True}]}
    def inspect(self,config=None):return check.inspect(config or self.config,self.root,{self.image})
    def test_narrow_reference_policy(self):
        self.assertEqual(self.inspect(),[])
    def test_rejects_host_exposure_or_added_capabilities(self):
        for key,value in [('network_mode','host'),('ports',[{'target':1,'published':'1'}]),
                          ('privileged',True),('cap_add',['NET_ADMIN','SYS_ADMIN']),('sysctls',{'net.ipv4.ip_forward':'1'}),
                          ('volumes_from',['foreign']),('links',['foreign']),('extra_hosts',['other:1.1.1.1']),
                          ('cap_drop','ALL'),('security_opt',['no-new-privileges:true','seccomp=unconfined']),
                          ('security_opt',['no-new-privileges:true','apparmor=unconfined'])]:
            cfg=copy.deepcopy(self.config); cfg['services']['awg_client'][key]=value
            with self.subTest(key=key): self.assertTrue(self.inspect(cfg))
    def test_rejects_wrong_devices_and_unsafe_mount(self):
        cfg=copy.deepcopy(self.config)
        cfg['services']['awg_client']['devices'][0]['source']='/dev/kvm'
        self.assertTrue(self.inspect(cfg))
        cfg=copy.deepcopy(self.config)
        cfg['services']['observer']['volumes'][0]['source']='/var/run/docker.sock'
        self.assertTrue(self.inspect(cfg))
        cfg=copy.deepcopy(self.config)
        cfg['services']['observer']['volumes'][0]['read_only']=False
        self.assertTrue(self.inspect(cfg))
    def test_rejects_network_bridges_and_unapproved_image(self):
        cfg=copy.deepcopy(self.config); cfg['networks']['front']['internal']=False
        self.assertTrue(self.inspect(cfg))
        cfg=copy.deepcopy(self.config); cfg['networks']['front']['driver']='host'
        self.assertTrue(self.inspect(cfg))
        cfg=copy.deepcopy(self.config); cfg['services']['observer']['networks']['resource']=None
        self.assertTrue(self.inspect(cfg))
        cfg=copy.deepcopy(self.config); cfg['services']['control']['image']='malicious:latest'
        self.assertTrue(self.inspect(cfg))


if __name__=='__main__':unittest.main()
