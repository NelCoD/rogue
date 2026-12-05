from concurrent.futures import ThreadPoolExecutor
import unittest

from client_hello_window import ClientHelloWindow


class ClientHelloWindowTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.window = ClientHelloWindow(clock=lambda: self.now)

    def observe(self, ip='192.0.2.1', port=8000, sni='web.example', fingerprint='a'):
        return self.window.observe(ip, port, {'sni':sni, 'fingerprint':fingerprint})

    def test_window_excludes_exactly_sixty_seconds_ago(self):
        self.assertEqual(self.observe(), {'count':1, 'status':'lower_bound'})
        self.now = self.window.WINDOW_NS - 1
        self.assertEqual(self.observe(), {'count':2, 'status':'lower_bound'})
        self.now += 1
        self.assertEqual(self.observe(), {'count':2, 'status':'complete'})

    def test_eviction_temporarily_marks_counts_as_lower_bounds(self):
        self.window = ClientHelloWindow(capacity=2, clock=lambda: self.now)
        self.now = self.window.WINDOW_NS
        self.assertEqual(self.observe(), {'count':1, 'status':'complete'})
        self.observe(sni='other.example')
        self.now += 1
        self.assertEqual(self.observe(), {'count':1, 'status':'lower_bound'})
        self.now = 2 * self.window.WINDOW_NS
        self.assertEqual(self.observe(), {'count':2, 'status':'complete'})

    def test_components_and_missing_observations(self):
        self.observe()
        for variant in ({'ip':'192.0.2.2'}, {'port':8001}, {'sni':'other.example'}, {'fingerprint':'b'}):
            self.assertEqual(self.observe(**variant)['count'], 1)
        self.assertEqual(self.observe(sni=None), {'count':None, 'status':'unavailable_sni'})
        self.assertEqual(self.window.observe('192.0.2.1', 8000, None), {'count':None, 'status':'unavailable_hello'})
        self.assertEqual(self.observe()['count'], 2)

    def test_concurrent_observations_include_the_current_connection_once(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.observe()['count'], range(64)))
        self.assertEqual(sorted(results), list(range(1, 65)))


if __name__ == '__main__':
    unittest.main()
