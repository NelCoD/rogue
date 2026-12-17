"""Transient UDP evidence. No payloads or handshake IDs enter the report."""
from traffic_detection.classify import DIRECTIONS

PAIR_WINDOW_NS = 30_000_000_000


def quic_initial(data, size):
    """Structural client Initial candidate (RFC 9000, 9369). No decryption."""
    if size < 1200 or len(data) < 7 or data[0] & 0xc0 != 0xc0:
        return None
    version = {(1, 0): 'v1', (0x6b3343cf, 1): 'v2'}.get(
        (int.from_bytes(data[1:5], 'big'), (data[0] >> 4) & 3))
    if not version:
        return None
    pos = 5
    for minimum in (8, 0):
        if pos >= len(data) or not minimum <= data[pos] <= 20:
            return None
        pos += 1 + data[pos]
    for token in (True, False):
        if pos >= len(data):
            return None
        width = 1 << (data[pos] >> 6)
        if pos + width > len(data):
            return None
        length = int.from_bytes(data[pos:pos+width], 'big') & ((1 << (8*width-2)) - 1)
        pos += width + length
        if pos > size or (not token and length < 20):
            return None
    return version


def ike_initial(data):
    """Recognize a full, unfragmented IKE_SA_INIT exchange member (RFC 7296)."""
    if len(data) < 28 or data[17:19] != b'\x20\x22' or data[20:24] != bytes(4):
        return None
    flags = data[19] & ~0x10  # Ignore the higher-version-supported bit.
    if flags not in (0x08, 0x20) or int.from_bytes(data[24:28], 'big') != len(data):
        return None
    response = flags == 0x20
    if not any(data[:8]) or any(data[8:16]) != response:
        return None
    kind, offset = data[16], 28
    required = {33, 34, 40}  # Security Association, Key Exchange, Nonce.
    for _ in range(32):
        if kind == 0:
            break
        if offset + 4 > len(data):
            return None
        size = int.from_bytes(data[offset+2:offset+4], 'big')
        # A proposal and transform, KE group and key material, or a 16-byte nonce.
        minimum = {33: 20, 34: 9, 40: 20}.get(kind, 4)
        if size < minimum or offset + size > len(data):
            return None
        required.discard(kind)
        kind, offset = data[offset], offset + size
    if kind or required or offset != len(data):
        return None
    return 'ikev2', response, data[:8]


def openvpn_reset(data, direction):
    """First UDP hard reset with key ID zero. A clear peer ID can link a pair."""
    if len(data) < 14 or not any(data[1:9]):
        return None
    response = direction == DIRECTIONS[1]
    opcode = data[0]
    if not response and opcode == (10 << 3):  # V3, tls-crypt-v2 wrapped client key.
        wrapped = int.from_bytes(data[-2:], 'big')
        initial_replay = data[9:13] == b'\0\0\0\x01' or data[9] == 0x0f  # early negotiation
        if 290 <= wrapped <= 1024 and len(data) - wrapped == 54 and initial_replay and any(data[13:17]):
            return 'openvpn', False, None
        return None
    if opcode != ((8 if response else 7) << 3):
        return None
    # Bare V2 and tls-auth with long replay ID and common HMAC sizes. The first
    # packet ID is zero inside the reliable control channel. The initial server
    # reset can acknowledge packet zero and name the client's session.
    for ack_size in ((12, 0) if response else (0,)):
        overhead = len(data) - 14 - ack_size
        if overhead not in (0, 24, 28, 36, 40, 56, 72):
            continue
        if overhead and (not any(data[overhead+1:overhead+5]) or not any(data[overhead+5:overhead+9])):
            continue
        ack = data[9+overhead:]
        if ack[-4:] != bytes(4):
            continue
        if not ack_size and ack[0] == 0:
            return 'openvpn', response, None if response else data[1:9]
        if ack_size and ack[:5] == b'\x01\0\0\0\0' and any(ack[5:13]):
            return 'openvpn', True, ack[5:13]
    # tls-crypt leaves the opcode and long replay ID visible, but encrypts the
    # ACK/session reference. An initial empty reset is only a single signal.
    if (len(data) in ((54, 66) if response else (54,)) and
            data[9:13] == b'\0\0\0\x01' and any(data[13:17])):
        return 'openvpn', response, None
    return None


def udp_handshake(data, direction):
    # Standard WireGuard initiation and response: type + 3 reserved bytes,
    # exact datagram length and response.receiver_index == init.sender_index.
    if len(data) == 148 and data[:4] == b'\x01\0\0\0' and any(data[8:40]):
        return 'wireguard', False, data[4:8]
    if len(data) == 92 and data[:4] == b'\x02\0\0\0' and any(data[12:44]):
        return 'wireguard', True, data[8:12]
    hint = openvpn_reset(data, direction) or ike_initial(data)
    if hint is None and data.startswith(bytes(4)):
        # Check both layouts: a native initiator SPI may also start with zeros.
        hint = ike_initial(data[4:])
    return hint


class UdpHandshakeEvidence:
    """Keep only one pending request per protocol and direction, per flow."""

    def __init__(self):
        self.inspected = 0
        self.pending = {}
        self.signals = {}

    def observe(self, hint, direction, now_ns):
        self.inspected += 1
        if hint is None:
            return
        protocol, response, identifier = hint
        self.signals.setdefault(protocol, 'single_message')
        if identifier is None:
            return
        if not response:
            self.pending[protocol, direction] = (identifier, now_ns)
            return
        opposite = DIRECTIONS[1] if direction == DIRECTIONS[0] else DIRECTIONS[0]
        request = self.pending.get((protocol, opposite))
        if request and identifier == request[0] and now_ns - request[1] <= PAIR_WINDOW_NS:
            self.signals[protocol] = 'linked_exchange'

    def report(self, packets, quality):
        # Archived/phase-sliced records contain only lengths and timing.
        status = 'observed' if self.inspected == packets else 'unavailable'
        if status == 'observed' and quality == 'incomplete':
            status = 'incomplete'
        return {'status': status, 'inspected_datagrams': self.inspected, 'signals': dict(self.signals)}
