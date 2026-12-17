"""Restrict acceptance tests to the local Docker engine."""
import json
import os


def require_local_endpoint(execute):
    # An explicit context takes precedence over DOCKER_HOST in the Docker CLI.
    host = os.environ.get('DOCKER_HOST')
    context = os.environ.get('DOCKER_CONTEXT')
    if context or not host:
        context = context or execute(['docker', 'context', 'show'])
        rows = json.loads(execute(['docker', 'context', 'inspect', context]))
        if len(rows) != 1:
            raise ValueError('expected one Docker context')
        host = rows[0].get('Endpoints', {}).get('docker', {}).get('Host')
    if os.name == 'posix' and isinstance(host, str) and host.startswith('unix:///'):
        return
    if os.name == 'nt' and host in ('npipe:////./pipe/dockerDesktopLinuxEngine',
                                   'npipe:////./pipe/docker_engine'):
        return
    raise ValueError('only a local Docker socket or Docker Desktop pipe is supported')
