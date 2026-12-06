import json
import unittest
from unittest.mock import Mock, patch

from local_docker import require_local_endpoint


class LocalEndpointTests(unittest.TestCase):
    def test_explicit_host(self):
        execute = Mock()
        for system, host in [('posix', 'unix:///var/run/docker.sock'),
                             ('nt', 'npipe:////./pipe/dockerDesktopLinuxEngine'),
                             ('nt', 'npipe:////./pipe/docker_engine')]:
            with self.subTest(host=host), patch('os.name', system), \
                    patch.dict('os.environ', {'DOCKER_HOST': host}, clear=True):
                require_local_endpoint(execute)
        execute.assert_not_called()

    def test_rejects_remote_hosts_and_unrecognized_pipes(self):
        for host in ('ssh://example', 'tcp://127.0.0.1:2375', 'unix://remote/path',
                     'npipe:////server/pipe/docker_engine', 'npipe:////./pipe/unrelated',
                     'npipe:////./pipe/docker_engine/extra'):
            with self.subTest(host=host), patch('os.name', 'nt'), \
                    patch.dict('os.environ', {'DOCKER_HOST': host}, clear=True):
                with self.assertRaises(ValueError):
                    require_local_endpoint(Mock())

    def test_selected_context_must_have_exactly_one_local_endpoint(self):
        endpoint = {'Endpoints': {'docker': {'Host': 'unix:///tmp/docker.sock'}}}
        for rows in ([], [{}], [endpoint, endpoint]):
            with self.subTest(rows=rows), patch.dict('os.environ', {}, clear=True):
                with self.assertRaises(ValueError):
                    require_local_endpoint(Mock(side_effect=['default', json.dumps(rows)]))
