"""Linux bench only: use the primary TLS session for the datagram connection."""
import json

VERSION = 'udp-tls-resume-v1'
MARKER = 'lab udp tls resumed'

# Keep the cache private to a single relay invocation, with no on-disk tickets.
# The parallel TCP transport must still perform a full handshake. Fail the
# experiment on fallback rather than mislabelling an ordinary handshake.
CLIENT = [
    ('primary := newWebTunnel(address, cfg)',
     'primary := newWebTunnel(address, cfg)\n\tcache := tls.NewLRUClientSessionCache(1)\n'
     '\tprimary.transport.TLSClientConfig.ClientSessionCache = cache'),
    ('tr := h.transport.Clone()',
     'tr := h.transport.Clone()\n\ttr.TLSClientConfig.ClientSessionCache = nil'),
    ('aux := newWebTunnel(address, cfg)',
     'aux := newWebTunnel(address, cfg)\n\t\t\taux.transport.TLSClientConfig.ClientSessionCache = cache'),
    ('len(resp.TLS.VerifiedChains) == 0 ||',
     'len(resp.TLS.VerifiedChains) == 0 || (path == "/datagrams") != resp.TLS.DidResume ||'),
    ('fmt.Println("dual relay ready")',
     'fmt.Println("'+MARKER+'")\n\t\t\tfmt.Println("dual relay ready")'),
]
SERVER = [
    ('switch r.URL.Path {',
     'if (r.URL.Path == "/datagrams") != r.TLS.DidResume {\n'
     '\t\t\thttp.NotFound(w, r)\n\t\t\treturn\n\t\t}\n'
     '\t\tif r.TLS.DidResume { fmt.Println("'+MARKER+'") }\n\t\tswitch r.URL.Path {'),
]


def spec(folder, name, files):
    mapping = {}
    for source, edits in files:
        data = source.read_text(encoding='utf-8')
        for old, new in edits:
            if data.count(old) != 1:
                raise ValueError('unexpected resumption hook in ' + source.name)
            data = data.replace(old, new)
        target = folder/source.name
        target.write_bytes(data.encode())
        mapping[str(source)] = str(target)
    path = folder/(name + '.json')
    path.write_text(json.dumps({'Replace':mapping}))
    return '-overlay=' + str(path)


def specs(root, core, go):
    client = spec(root, 'resume-client', [(core/'flow.go', CLIENT)])
    server = spec(root, 'resume-server', [
        (go/'main_linux.go', [('SessionTicketsDisabled: true', 'SessionTicketsDisabled: false')]),
        (go/'http_linux.go', SERVER)])
    return client, server
