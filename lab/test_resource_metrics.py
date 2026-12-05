import copy
import unittest
import resource_metrics


class ResourceMetricsTests(unittest.TestCase):
    def test_delta_preserves_scope_and_rejects_invalid_counters(self):
        before={'status':'ok','roles':{'client':{'container_id':'a','monotonic_ns':10,'cpu_total_ns':5,
                    'interfaces':{'eth0':{'rx_bytes':10,'tx_bytes':20}}}}}
        after=copy.deepcopy(before)
        after['roles']['client'].update(monotonic_ns=20,cpu_total_ns=12)
        after['roles']['client']['interfaces']['eth0'].update(rx_bytes=15,tx_bytes=28)
        value=resource_metrics.delta(before,after)
        self.assertEqual((value['status'],value['peer_cpu_ns'],value['peer_ethernet_bytes']),('ok',7,13))
        after['roles']['client']['interfaces']['eth0']['rx_bytes']=9
        self.assertEqual(resource_metrics.delta(before,after)['status'],'unavailable')
        after=copy.deepcopy(before); after['roles']['client']['container_id']='b'
        self.assertEqual(resource_metrics.delta(before,after)['status'],'unavailable')
        self.assertEqual(resource_metrics.delta({'status':'unavailable'},after)['status'],'unavailable')
        self.assertEqual(resource_metrics.delta({'status':'ok','roles':{}},{'status':'ok','roles':{}})['status'],'unavailable')


if __name__=='__main__': unittest.main()
