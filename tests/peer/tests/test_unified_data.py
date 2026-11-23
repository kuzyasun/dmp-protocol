from dataclasses import replace
import unittest

from dmp_peer.events import Advance, ApplicationData, ApplicationEvent, ApplicationRequest, Cancel, Receive, TxAdmit, TxSubmit, TxTerminal
from dmp_peer.frame import CoreFrame, Extension, Fragment, FrameError, crc32c, encode_uleb, parse_frame
from dmp_peer.relay import TransparentRelay
from dmp_peer.security import AuthorizationError, MAX_PN
from dmp_peer.stream_r import encode_stream_r

import test_optional_security_none as none_helpers
import test_p21d_selective as secure_helpers


def events_of(events, kind):
    return [e for e in events if isinstance(e, ApplicationEvent) and e.kind == kind]


class UnifiedDataTests(unittest.TestCase):
    def test_four_data_combinations_share_delivery_in_none_and_sec1(self):
        for secure in (False, True):
            if secure:
                sender, receiver = secure_helpers.P21DSelectiveIntegrationTests().pair(
                    "test-direct-data-both-nnpsk0.json"
                )
            else:
                fixture = none_helpers.NoneEndpointTests()
                fixture.setUp()
                sender, receiver = fixture._pair("test-direct-data-both-none.json")
            time = 500
            for ack in (False, True):
                for length in (70, 300):
                    with self.subTest(secure=secure, acknowledged=ack, bytes=length):
                        payload = bytes(index % 251 for index in range(length))
                        outgoing = sender.handle(ApplicationData(2, payload, ack, time))
                        admitted, = events_of(outgoing, "data_admitted")
                        wires = secure_helpers.extract_and_settle(sender, outgoing, at_ms=time + 1)
                        self.assertEqual(len(wires), 1 if length == 70 else 5)
                        incoming, replies = secure_helpers.send_receive(receiver, wires, start_ms=time + 2)
                        received, = events_of(incoming, "data_received")
                        self.assertEqual((received.service_id, received.source, received.payload),
                                         (2, sender.local_node_id, payload))
                        self.assertFalse(receiver.reassembly.active)
                        self.assertEqual(len(replies), int(ack))
                        if ack:
                            receipt = sender.handle(Receive(0, replies[0], time + 10))
                            identity, = events_of(receipt, "data_receipt")
                            self.assertEqual(identity.exchange_id, admitted.exchange_id)
                            released, = events_of(receipt, "data_credit")
                            self.assertEqual(released.exchange_id, admitted.exchange_id)
                        else:
                            self.assertFalse(sender.outgoing_data)
                        time += 100

    def test_best_effort_completion_fence_expires_and_blocks_cross_type_reuse(self):
        fixture = none_helpers.NoneEndpointTests()
        fixture.setUp()
        sender, receiver = fixture._pair("test-direct-data-both-none.json")
        payload = b"x" * 300
        wires = [encode_stream_r(raw) for raw in sender._build_data_frames(2, 99, payload, ack_req=False)]
        secure_helpers.send_receive(receiver, wires[:1], start_ms=100)
        key = (sender.namespace, sender.local_node_id, sender.local_epoch, 99)
        self.assertIsNone(receiver.reassembly.active[key].selective_feedback_due_ms)

        # The same own sequence on a valid CRC REQ cannot reach its handler.
        req = CoreFrame(0, 2, 99, extensions=(Extension(4, True, False, encode_uleb(2)),), payload=b"req")
        rejected = receiver.handle(Receive(0, encode_stream_r(sender._encode_endpoint_frame(req)), 101))
        self.assertEqual(rejected, ())
        self.assertIn(key, receiver.reassembly.active)
        delivered, replies = secure_helpers.send_receive(receiver, wires[1:], start_ms=102)
        self.assertEqual(len(events_of(delivered, "data_received")), 1)
        self.assertEqual(replies, [])
        fence = receiver.reassembly.completed[key]
        self.assertNotIn(key, receiver.reassembly.active)
        self.assertEqual(receiver.handle(Receive(0, wires[0], 120)), ())
        self.assertIs(receiver.reassembly.completed[key], fence)
        receiver.handle(Advance(fence.expires_at_ms))
        self.assertNotIn(key, receiver.reassembly.completed)
        self.assertNotIn(key, receiver.reassembly.tombstones)

    def test_radio_rejects_best_effort_geometry_and_forwards_reserved_type_opaquely(self):
        sender, receiver = secure_helpers.P21DSelectiveIntegrationTests().pair()
        before = sender.next_seq
        events = sender.handle(ApplicationData(2, b"x" * 300, False, 250))
        self.assertEqual(len(events_of(events, "protocol_rejection")), 1)
        self.assertEqual(sender.next_seq, before)
        ordinary, *_ = sender._build_data_frames(2, before, b"x" * 300, ack_req=False)
        self.assertEqual(receiver.handle(Receive(0, ordinary, 251)), ())
        self.assertFalse(receiver.reassembly.active)
        reserved = b"\x45" + ordinary[1:]
        with self.assertRaisesRegex(FrameError, "reserved"):
            parse_frame(reserved)
        relay = TransparentRelay(secure_helpers.manifest_bytes("radio-nnpsk0.json"), 30)
        forwarded = relay.receive(reserved, 250)
        self.assertTrue(forwarded.forwarded)
        self.assertEqual(forwarded.frame[0], 0x45)
        self.assertEqual(receiver.handle(Receive(0, forwarded.frame, 252)), ())

    def test_none_relay_preserves_reserved_type_and_recomputes_crc(self):
        fixture = none_helpers.NoneEndpointTests()
        fixture.setUp()
        sender, receiver = fixture._pair("radio-none.json")
        ordinary, = sender._build_data_frames(2, 11, b"opaque", ack_req=True)
        reserved_body = bytes((0x45,)) + ordinary[1:-4]
        reserved = reserved_body + crc32c(reserved_body).to_bytes(4, "little")
        relay = TransparentRelay(secure_helpers.manifest_bytes("radio-none.json"), 30)
        forwarded = relay.receive(reserved, 100)
        self.assertTrue(forwarded.forwarded)
        self.assertEqual(forwarded.frame[0], 0x45)
        body = forwarded.frame[:-4]
        self.assertEqual(int.from_bytes(forwarded.frame[-4:], "little"), crc32c(body))
        self.assertEqual(receiver.handle(Receive(0, forwarded.frame, 101)), ())

    def test_schema_rejection_releases_payload_but_retains_fragment_fence(self):
        fixture = none_helpers.NoneEndpointTests()
        fixture.setUp()
        sender, receiver = fixture._pair("test-direct-data-both-none.json")
        receiver._data_validators[2] = lambda payload: payload.startswith(b"valid")
        for sequence, payload in ((20, b"bad"), (21, b"bad" * 100), (22, b"valid" * 60)):
            wires = [encode_stream_r(raw) for raw in sender._build_data_frames(2, sequence, payload)]
            incoming, replies = secure_helpers.send_receive(receiver, wires, start_ms=10 * sequence)
            self.assertFalse(receiver.reassembly.active)
            key = (sender.namespace, sender.local_node_id, sender.local_epoch, sequence)
            if sequence == 22:
                self.assertEqual([e.payload for e in events_of(incoming, "data_received")], [payload])
                self.assertEqual(len(replies), 1)
            else:
                self.assertFalse(events_of(incoming, "data_received"))
                self.assertFalse(replies)
                self.assertNotIn(key, receiver.delivery.accepted_messages)
                self.assertEqual(key in receiver.reassembly.tombstones, sequence == 21)

    def test_data_only_principal_and_stable_receipt_after_s7_expiry(self):
        helper = secure_helpers.P21DSelectiveIntegrationTests()
        sender, receiver = helper.pair()
        sender.set_sec1_grants(sender.local_node_id, 2, frozenset({"data"}))
        receiver.set_sec1_grants(sender.local_node_id, 2, frozenset({"data"}))
        with self.assertRaises(AuthorizationError):
            receiver.set_sec1_grants(sender.local_node_id, 1, frozenset({"data"}))
        helper.grant_service2_freshness(sender, receiver)
        token = sender.active_freshness_token
        grant = receiver.freshness_manager.grants[token]
        denied = sender.handle(ApplicationRequest(2, b"requires REQ permission", 250))
        self.assertEqual([e.status for e in events_of(denied, "protocol_rejection")], [6])
        self.assertFalse(any(isinstance(event, TxSubmit) for event in denied))
        self.assertEqual(sender.active_freshness_token, token)

        seq = sender.next_seq
        impossible = replace(sender._data_template(2, seq, True, token), fragment=Fragment(0, 32, 64))
        invalid = sender._encrypt_and_encode(impossible, plaintext=b"z" * 32)
        self.assertEqual(receiver.handle(Receive(0, invalid, 300)), ())
        self.assertIsNone(grant.bound_identity)
        self.assertFalse(receiver.reassembly.active)

        payload = b"accepted with S7 DATA permission"
        outgoing = sender.handle(ApplicationData(2, payload, True, 1_999, token))
        wire, = secure_helpers.extract_and_settle(sender, outgoing, at_ms=2_000)
        delivered, receipts = secure_helpers.send_receive(receiver, [wire], start_ms=2_001)
        self.assertEqual(len(events_of(delivered, "data_received")), 1)
        initial = parse_frame(receipts[0])
        retry, = sender._build_data_frames(2, seq, payload, freshness_token=token)
        too_soon, early = secure_helpers.send_receive(receiver, [retry], start_ms=2_010)
        self.assertEqual(too_soon + early, [])

        expired = grant.issued_at_ms + grant.granted_lifetime_ms
        retry, = sender._build_data_frames(2, seq, payload, freshness_token=token)
        repeated, receipts = secure_helpers.send_receive(receiver, [retry], start_ms=expired)
        self.assertEqual(events_of(repeated, "data_received"), [])
        repeat = parse_frame(receipts[0])
        self.assertEqual(repeat.sequence, initial.sequence)
        self.assertEqual(repeat.extensions, initial.extensions)
        self.assertGreater(repeat.security.packet_number, initial.security.packet_number)

    def test_freshness_is_rechecked_after_typed_validation(self):
        helper = secure_helpers.P21DSelectiveIntegrationTests()
        sender, receiver = helper.pair()
        helper.grant_service2_freshness(sender, receiver)
        token = sender.active_freshness_token
        grant = receiver.freshness_manager.grants[token]
        expiration = grant.issued_at_ms + grant.granted_lifetime_ms
        payload = b"s" * 256
        wires = sender._build_data_frames(2, 45, payload, freshness_token=token)
        prefix, replies = secure_helpers.send_receive(receiver, wires[:-1], start_ms=5000)
        self.assertEqual(prefix + replies, [])
        key = (sender.namespace, sender.local_node_id, sender.local_epoch, 45)
        self.assertGreater(receiver.reassembly.active[key].expires_at_ms, expiration)
        checked = []

        def validate(delivered):
            checked.append(delivered)
            return True

        receiver._data_validators[2] = validate
        receiver._monotonic_ms = lambda: expiration
        rejected = receiver.handle(Receive(0, wires[-1], 5010))
        self.assertEqual(checked, [payload])
        self.assertEqual(rejected, ())
        self.assertNotIn(key, receiver.reassembly.active)
        self.assertIn(key, receiver.reassembly.tombstones)
        self.assertNotIn(key, receiver.delivery.accepted_messages)

    def test_exhausted_slice_can_report_partial_transmission(self):
        fixture = none_helpers.NoneEndpointTests()
        fixture.setUp()
        sender, _ = fixture._pair("test-direct-data-both-none.json")
        outgoing = sender.handle(ApplicationData(2, b"a" * 300, False, 100))
        first, = [e for e in outgoing if isinstance(e, TxSubmit)]
        sender.handle(TxAdmit(first.handle, first.generation, True, None, 101))
        next_slice, = [e for e in sender.handle(TxTerminal(
            first.handle, first.generation, "transmitted", 102
        )) if isinstance(e, TxSubmit)]
        sender.handle(TxAdmit(next_slice.handle, next_slice.generation, False, "busy", 103))
        retry, = [e for e in sender.handle(Advance(104)) if isinstance(e, TxSubmit)]
        self.assertEqual(retry.not_after_ms, first.not_after_ms)
        final = sender.handle(TxAdmit(retry.handle, retry.generation, False, "busy", 105))
        self.assertEqual([e.payload for e in events_of(final, "data_tx")], [b"possible"])
        self.assertEqual(len(events_of(final, "data_credit")), 1)

    def test_insufficient_protection_budget_refuses_without_committing(self):
        sender, _ = secure_helpers.P21DSelectiveIntegrationTests().pair(
            "test-direct-data-both-nnpsk0.json"
        )
        sender.association.next_send_pn = MAX_PN
        expected_seq = sender.next_seq
        refused = sender.handle(ApplicationData(2, b"x" * 300, False, 250))
        self.assertEqual(len(events_of(refused, "protocol_rejection")), 1)
        self.assertFalse(sender.outgoing_data)
        self.assertEqual(sender.next_seq, expected_seq)
        self.assertEqual(sender.association.next_send_pn, MAX_PN)

    def test_shared_sender_release_wakes_a_data_caller_with_no_transfer(self):
        fixture = none_helpers.NoneEndpointTests()
        fixture.setUp()
        sender, _ = fixture._pair("test-direct-data-both-none.json")
        sender.handle(ApplicationRequest(2, b"request", 100, not_after_ms=110))
        for payload in (b"a", b"b", b"c"):
            events = sender.handle(ApplicationData(2, payload, True, 101))
            self.assertEqual(len(events_of(events, "data_admitted")), 1)
        refused = sender.handle(ApplicationData(2, b"waiting", True, 102))
        self.assertEqual(len(events_of(refused, "protocol_rejection")), 1)
        self.assertFalse(events_of(refused, "data_admitted"))

        released = sender.handle(Advance(110))
        credit, = events_of(released, "data_credit")
        self.assertEqual(credit.exchange_id, 0)
        retried = sender.handle(ApplicationData(2, b"waiting", True, 111))
        self.assertEqual(len(events_of(retried, "data_admitted")), 1)

    def test_busy_attempt_bound_and_delayed_cancellation_release(self):
        fixture = none_helpers.NoneEndpointTests()
        fixture.setUp()
        sender, _ = fixture._pair("test-direct-data-both-none.json")

        out = sender.handle(ApplicationData(2, b"a", False, 100))
        first, = [e for e in out if isinstance(e, TxSubmit)]
        refused = sender.handle(TxAdmit(first.handle, first.generation, False, "busy", 101))
        self.assertFalse(any(isinstance(e, TxSubmit) for e in refused))
        retry, = [e for e in sender.handle(Advance(102)) if isinstance(e, TxSubmit)]
        self.assertEqual(retry.not_after_ms, first.not_after_ms)
        refused = sender.handle(TxAdmit(retry.handle, retry.generation, False, "busy", 103))
        self.assertEqual([e.payload for e in events_of(refused, "data_tx")], [b"unsent"])
        self.assertEqual(len(events_of(refused, "data_credit")), 1)

        out = sender.handle(ApplicationData(2, b"b", False, 104))
        borrowed, = [e for e in out if isinstance(e, TxSubmit)]
        sender.handle(TxAdmit(borrowed.handle, borrowed.generation, True, None, 105))
        expiring = sender.handle(Advance(borrowed.not_after_ms))
        self.assertEqual(len([e for e in expiring if isinstance(e, Cancel)]), 1)
        self.assertFalse(events_of(expiring, "data_credit"))
        self.assertIn(borrowed.handle, sender.active_submissions)
        final = sender.handle(TxTerminal(
            borrowed.handle, borrowed.generation, "possibly_transmitted", borrowed.not_after_ms + 1
        ))
        self.assertEqual([e.payload for e in events_of(final, "data_tx")], [b"possible"])
        self.assertEqual(len(events_of(final, "data_credit")), 1)


if __name__ == "__main__":
    unittest.main()
