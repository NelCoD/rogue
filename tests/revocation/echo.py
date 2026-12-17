"""Private TCP, UDP and single-record DNS target for the revocation lab."""
import asyncio
from contextlib import ExitStack, suppress
from ipaddress import IPv4Address
import struct


HOST = "10.245.9.10"
QUESTION = b"\x02p0\x04test\x00" + struct.pack("!HH", 1, 1)
QUERY = struct.pack("!5H", 0x0100, 1, 0, 0, 0) + QUESTION
ANSWER = (struct.pack("!5H", 0x8180, 1, 1, 0, 0) + QUESTION
          + struct.pack("!HHHIH", 0xC00C, 1, 1, 0, 4) + IPv4Address(HOST).packed)


async def tcp_echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass  # The gateway may reset the stream during revocation.
    finally:
        writer.close()
        with suppress(ConnectionError):
            await writer.wait_closed()


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


class DNS(Echo):
    def datagram_received(self, data, addr):
        if data[2:] == QUERY:
            self.transport.sendto(data[:2] + ANSWER, addr)


async def main():
    loop = asyncio.get_running_loop()
    async with await asyncio.start_server(tcp_echo, HOST, 8080) as server:
        with ExitStack() as stack:
            for protocol, port in ((Echo, 8081), (DNS, 53)):
                transport, _ = await loop.create_datagram_endpoint(protocol, local_addr=(HOST, port))
                stack.callback(transport.close)
            print("READY", flush=True)
            await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
