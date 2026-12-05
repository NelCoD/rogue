"""TLS contexts for the Rogue application tunnel and the ordinary HTTPS control."""

from pathlib import Path
import ssl


def tunnel_client_context(directory=Path('/certs')):
    context = ssl.create_default_context(cafile=str(directory / 'ca.crt'))
    # TLS 1.2 exposes the client certificate during mutual authentication.
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(directory / 'client.crt', directory / 'client.key')
    return context


def server_context(client_cert=False, https=False, directory=Path('/certs')):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3 if client_cert else ssl.TLSVersion.TLSv1_2
    name = 'https' if https else 'server'
    context.load_cert_chain(directory / (name + '.crt'), directory / (name + '.key'))
    if client_cert:
        context.load_verify_locations(directory / 'ca.crt')
        context.verify_mode = ssl.CERT_REQUIRED
        context.set_alpn_protocols(['h2'])
    elif https:
        context.set_alpn_protocols(['h2', 'http/1.1'])
    return context
