#!/usr/bin/env python3
"""Test fixture: use a second locally certified SNI without weakening TLS.

This is a deliberately simple test of the measurement harness, not a VPN
transport design or evidence of resistance to real filtering.
"""
import ssl
import importlib.util

# /work/tun also contains a peer.py, so load the intended NAT peer explicitly.
spec=importlib.util.spec_from_file_location('nat_fixture_peer','/work/nat/peer.py')
peer=importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)

original_context = peer.base.context


class VerifiedContext:
    def __init__(self, context):
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            raise RuntimeError('fixture requires normal certificate and hostname verification')
        self.context = context

    def wrap_socket(self, sock, *args, **kwargs):
        if kwargs.get('server_hostname') != 'rogue-server':
            raise ValueError('unexpected server name')
        # The disposable test CA issues this name as an additional SAN.
        kwargs['server_hostname'] = 'control.local'
        return self.context.wrap_socket(sock, *args, **kwargs)


def context(role):
    if role != 'client':
        raise ValueError('fixture is only for the local client')
    return VerifiedContext(original_context(role))


peer.base.context = context
peer.main('client')
