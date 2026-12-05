import json
import contextlib
import io
import os
import subprocess
import unittest
from unittest.mock import patch

from udp_net import run


class LocalComposeTests(unittest.TestCase):
    def config(self):
        image = 'sha256:' + 'a' * 64
        mounts = [{'type': 'bind', 'source': str(path), 'read_only': True}
                  for path in (run.ROOT / 'session.py', run.ROOT.parent / 'udp_impair.py', run.ROOT.parent / 'udp_benchmark.py',
                               run.ROOT / 'quic_observation.py', run.ROOT.parent / 'quic_observer.py', run.ROOT.parent / 'quic_test_vectors.py')]
        services = {}
        for name, networks in (('client', {'front': {}}), ('proxy', {'front': {}, 'back': {}}), ('server', {'back': {}})):
            services[name] = {'image': image, 'pull_policy': 'never', 'read_only': True,
                              'cap_drop': ['ALL'], 'networks': networks, 'volumes': mounts}
        return image, {'services': services, 'networks': {'front': {'internal': True}, 'back': {'internal': True}}}

    def test_compose_preflight_rejects_unsafe_changes(self):
        image, config = self.config()
        run.verify_compose(config, image)
        for field, value in (('ports', ['0.0.0.0:80:80']), ('privileged', True), ('network_mode', 'host'),
                             ('pull_policy', 'always'), ('build', '.')):
            with self.subTest(field=field):
                original = config['services']['client'].get(field)
                config['services']['client'][field] = value
                with self.assertRaises(RuntimeError):
                    run.verify_compose(config, image)
                if original is None:
                    del config['services']['client'][field]
                else:
                    config['services']['client'][field] = original
        config['networks']['front']['internal'] = False
        with self.assertRaises(RuntimeError):
            run.verify_compose(config, image)

    def test_wrong_mount_and_multiple_json_records_rejected(self):
        image, config = self.config()
        config['services']['client']['volumes'][0]['source'] = '/tmp/foreign'
        with self.assertRaises(RuntimeError):
            run.verify_compose(config, image)
        with self.assertRaises(RuntimeError):
            run.json_log('{"role":"client"}\n{"role":"client"}', 'client')
        self.assertEqual(run.json_log('noise\n{"role":"server","ok":1}', 'server')['ok'], 1)

    def test_generated_name_collision_aborts_without_cleanup(self):
        # Pre-existing containers with the generated project label must never be removed.
        calls = []
        def fake_command(args, **kwargs):
            calls.append(args)
            if args[1:3] == ['image', 'inspect']:
                return 'sha256:' + 'a' * 64
            if args[1:3] == ['compose', 'ls']:
                return '[]'
            if args[1:3] == ['container', 'ls']:
                return 'preexisting-container'
            raise AssertionError(args)
        with patch.dict(os.environ, {'DOCKER_HOST': 'unix:///tmp/mock.sock'}, clear=True), \
             patch.object(run.secrets, 'token_hex', return_value='1' * 16), \
             patch.object(run, 'command', side_effect=fake_command), \
             patch('sys.argv', ['run.py', '--image', 'example']), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run.main(), 1)
        self.assertFalse(any('down' in args or 'up' in args for args in calls))

    def test_remote_docker_host_is_rejected_before_commands(self):
        with patch.dict(os.environ, {'DOCKER_HOST': 'tcp://remote:2375'}, clear=True), \
             patch.object(run, 'command') as command, \
             patch('sys.argv', ['run.py', '--image', 'example']), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run.main(), 1)
        command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
