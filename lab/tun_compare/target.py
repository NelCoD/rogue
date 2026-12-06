"""Isolated TLS 1.3 handshake target for REALITY on server loopback."""
import asyncio
import ssl


async def accept(reader, writer):
    writer.close()
    await writer.wait_closed()


async def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(['h2', 'http/1.1'])
    ctx.load_cert_chain('/certs/server.crt', '/certs/server.key')
    ctx.set_servername_callback(lambda *_: print('target contacted', flush=True))
    server = await asyncio.start_server(accept, '127.0.0.1', 10443, ssl=ctx, ssl_handshake_timeout=5)
    async with server:
        print('target ready', flush=True)
        await server.serve_forever()


if __name__ == '__main__':
    asyncio.run(main())
