"""Pass wire-format fixtures through the same parser and collector as the sensor."""
import json
import struct
import unittest

import packet_capture as capture
import quic_test_vectors
from aligned import capture as aligned_capture, observer as aligned_observer
from test_packet_capture import LOCAL, REMOTE, frame


def wireguard_pair(index=b'IDX!'):
    return (b'\x01\0\0\0' + index + b'X' * 140,
            b'\x02\0\0\0SELF' + index + b'Y' * 80)


def openvpn_pair(wrap=b''):
    client = b'\x38ClientID' + wrap + bytes(5)
    server = b'\x40ServerID' + wrap + b'\x01' + bytes(4) + b'ClientID' + bytes(4)
    return client, server


def ike_message(response=False, natt=False, initiator=b'Init_SPI'):
    # One proposal (IKE, with one transform), a KE and a 32-byte nonce.
    proposal = bytes.fromhex('0000001001010001000000080400001f')
    sa = struct.pack('!BBH', 34, 0, len(proposal) + 4) + proposal
    ke = struct.pack('!BBHHH', 40, 0, 40, 31, 0) + b'K' * 32
    nonce = struct.pack('!BBH', 0, 0, 36) + b'N' * 32
    payloads = sa + ke + nonce
    header = struct.pack('!8s8sBBBBII', initiator, b'Resp_SPI' if response else bytes(8),
                         33, 0x20, 34, 0x20 if response else 0x08, 0, 28 + len(payloads))
    return (bytes(4) if natt else b'') + header + payloads


def ingest(collector, payload, time_ns, reverse=False, client_port=12345):
    observed = capture.parse_frame(frame('udp', reverse, payload, client_port), LOCAL, REMOTE,
                                   4433, 'udp', inspect_udp=True)
    collector.observe(observed, time_ns)


def report(collector, drops=0, **kwargs):
    return collector.report('local', 'eth0', 60_000_000_000, {'drops': drops}, 'signal', **kwargs)


class UdpHandshakeTests(unittest.TestCase):
    def test_wireguard_bare_and_tls_auth_openvpn_native_and_natt_ike(self):
        long_replay = struct.pack('!II', 1, 1_779_000_000)
        pairs = [('wireguard', *wireguard_pair()), ('openvpn', *openvpn_pair()),
                 ('ikev2', ike_message(), ike_message(True)),
                 ('ikev2', ike_message(natt=True), ike_message(True, natt=True))]
        for digest_size in (20, 32, 64):
            pairs.append(('openvpn', *openvpn_pair(b'H' * digest_size + long_replay)))
        for protocol, request, response in pairs:
            with self.subTest(protocol=protocol, request_len=len(request)):
                observer = capture.Collector('udp')
                ingest(observer, request, 10)
                self.assertEqual(report(observer)['flows'][0]['udp_handshakes']['signals'],
                                 {protocol: 'single_message'})
                ingest(observer, response, 20, reverse=True)
                result = report(observer)
                self.assertEqual(result['flows'][0]['udp_handshakes'],
                                 {'status': 'observed', 'inspected_datagrams': 2,
                                  'signals': {protocol: 'linked_exchange'}})
                for private_wire_value in ('ClientID', 'Init_SPI', 'IDX!', '_udp_handshake'):
                    self.assertNotIn(private_wire_value, json.dumps(result))

    def test_tls_crypt_can_give_a_single_signal_without_a_linkable_peer_id(self):
        replay = struct.pack('!II', 1, 1_779_000_000)
        wrapped_len = 299
        wrapped = b'W' * (wrapped_len - 2) + struct.pack('!H', wrapped_len)
        for opcode, extra, replay_id in ((0x38, b'', 1), (0x50, wrapped, 1),
                                         (0x50, wrapped, 0x0f000001)):
            observer = capture.Collector('udp')
            client = bytes([opcode]) + b'ClientID' + struct.pack('!I', replay_id) + replay[4:] + b'T' * 32 + b'X' * 5 + extra
            ingest(observer, client, 1)
            self.assertEqual(report(observer)['flows'][0]['udp_handshakes']['signals'],
                             {'openvpn': 'single_message'})
            if extra:
                self.assertIsNone(capture.udp_handshake(client[:-2] + b'\x04\x00', capture.DIRECTIONS[0]))
            ingest(observer, b'\x40ServerID' + replay + b'U' * 32 + b'Y' * 17, 2, reverse=True)
            self.assertEqual(report(observer)['flows'][0]['udp_handshakes']['signals'],
                             {'openvpn': 'single_message'})

    def test_pairs_require_opposite_direction_flow_reference_and_time(self):
        request, response = wireguard_pair()
        for reverse, port, delay, reply in ((False, 12345, 10, response),
                                            (True, 12346, 10, response),
                                            (True, 12345, capture.PAIR_WINDOW_NS + 1, response),
                                            (True, 12345, 10, wireguard_pair(b'else')[1])):
            observer = capture.Collector('udp')
            ingest(observer, request, 1)
            ingest(observer, request, 1)  # Retransmission alone is one-sided.
            ingest(observer, reply, 1 + delay, reverse, port)
            for flow in report(observer)['flows']:
                self.assertEqual(flow['udp_handshakes']['signals'], {'wireguard': 'single_message'})
        observer = capture.Collector('udp')
        ingest(observer, openvpn_pair()[0], 1)
        ingest(observer, openvpn_pair()[1].replace(b'ClientID', b'Other_ID'), 2, True)
        self.assertEqual(report(observer)['flows'][0]['udp_handshakes']['signals'],
                         {'openvpn': 'single_message'})

    def test_control_traffic_truncation_and_invalid_declared_lengths(self):
        ike = ike_message()
        bad_chain = bytearray(ike)
        bad_chain[30:32] = b'\xff\xff'
        marker_only = bytes(4) + struct.pack('!I', 111) + b'X' * 56
        for data in (b'', quic_test_vectors.V1, quic_test_vectors.V2, b'\xff', marker_only,
                     wireguard_pair()[0][:-1], b'\x01\0\0\0' + bytes(144), b'\x38' + b'A' * 40,
                     openvpn_pair()[0][:-1], b'\x50ClientID' + bytes(400), ike[:-1], bad_chain,
                     ike[:20] + b'\0\0\0\x01' + ike[24:], bytes(8) + ike[8:]):
            with self.subTest(first_bytes=data[:4], size=len(data)):
                self.assertIsNone(capture.udp_handshake(data, capture.DIRECTIONS[0]))
        padded = frame('udp', payload=b'echo') + wireguard_pair()[0]
        self.assertIsNone(capture.parse_frame(padded, LOCAL, REMOTE, 4433, 'udp',
                                              inspect_udp=True)['_udp_handshake'])
        broken = bytearray(frame('udp', payload=b'echo'))
        broken[38:40] = b'\xff\xff'  # UDP length extends past the IPv4 boundary.
        self.assertEqual(capture.parse_frame(broken, LOCAL, REMOTE, 4433, 'udp', inspect_udp=True),
                         'invalid_udp_length')

    def test_unavailable_in_metadata_only_phase_and_quality_on_loss(self):
        observer = aligned_observer.Collector('udp')
        observer.capture_start_ns = 0
        request, response = wireguard_pair()
        for when, reverse, payload in ((1, False, request), (2, True, response)):
            observed = aligned_observer.parse_frame(frame('udp', reverse, payload), LOCAL, REMOTE,
                                                    4433, 'udp')
            observer.observe(observed, when)
        self.assertEqual(report(observer)['flows'][0]['udp_handshakes']['signals'],
                         {'wireguard': 'linked_exchange'})
        sliced = aligned_capture.segment(report(observer), 2, 'udp', 'warm', 3)
        self.assertEqual(sliced['flows'][0]['udp_handshakes'],
                         {'status': 'unavailable', 'inspected_datagrams': 0, 'signals': {}})
        for low_quality in (report(observer, drops=1), report(observer, drain_complete=False)):
            self.assertEqual(low_quality['quality'], 'incomplete')
            self.assertEqual(low_quality['flows'][0]['udp_handshakes']['status'], 'incomplete')
        tcp = capture.Collector('tcp')
        tcp.observe(capture.parse_frame(frame(), LOCAL, REMOTE, 4433, 'tcp', inspect_udp=True), 1)
        self.assertEqual(report(tcp)['flows'][0]['udp_handshakes']['status'], 'unsupported_transport')


if __name__ == '__main__':
    unittest.main()
