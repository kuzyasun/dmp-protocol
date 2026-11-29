"""Host-only validation tests for the physical SAMPLE-1 epoch transition runner."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call

EMBEDDED_DIR = Path(__file__).resolve().parents[2] / "embedded" / "espnow_dmp"
sys.path.insert(0, str(EMBEDDED_DIR))

from serial_dmp_common import DmpTestError, pair_ready_identity
from serial_dmp_epoch_transition import (
    _ready_without_reset,
    _reboot_and_observe,
    load_live_pair_context,
    load_retry2_initialization_deadline,
    stale_read_violation,
    validate_busy_rotation_event,
    validate_epoch_rotation_event,
    validate_persisted_epoch,
)

SESSION = "0123456789abcdef"
NVS_CHECK = {
    "event": "nvs_epoch_check",
    "session": SESSION,
    "status": "ok",
    "namespace": "dmp_test_nvs",
    "key": "s1_epoch_test",
    "has_previous": True,
    "previous_epoch": 56,
    "reserved_epoch": 57,
}


def rotation_event(**overrides):
    event = {
        "event": "sample1_epoch_transition",
        "session": SESSION,
        "status": "ok",
        "owner_status": 0,
        "previous_epoch": 57,
        "reserved_epoch": 58,
        "new_epoch": 58,
        "sample_value": 0x55667788,
        "peer_records_before": 1,
        "peer_records_after": 0,
        "owner_active": True,
        "sample_published": True,
    }
    event.update(overrides)
    return event


class TestDmpEpochTransition(unittest.TestCase):
    def test_fixed_roles_are_ready_before_and_after_live_epoch_restart(self):
        ready = {
            "event": "ready", "idf": "ESP-IDF v6.1",
            "firmware": "dmp-espnow-dmp/0.1", "mac": "28:37:2f:75:5d:64",
            "channel": 1, "boot_id": "a" * 16, "reset_reason": "power_on",
            "decoded_core_mtu_bytes": 256, "stream_r_encoded_mtu_bytes": 263,
            "espnow_v1_payload_mtu_bytes": 250, "espnow_v2_payload_mtu_bytes": 1470,
            "espnow_version": 2, "peer_capacity": 1,
            "test_mode": "authenticated-dmp-endpoint",
        }
        for target, role in (("esp32s3", "controller"), ("esp32c3", "peer")):
            with self.subTest(target=target, role=role):
                before = {**ready, "target": target, "fixed_role": role}
                requested = {"event": "reboot_requested", "target": target, "boot_id": "a" * 16}
                after = {**before, "boot_id": "b" * 16, "reset_reason": "software"}
                device = Mock(event_count=0)
                device.wait_for_event.side_effect = [before, requested, after]
                self.assertEqual(_ready_without_reset(device, target, "a" * 16, 1.0), before)
                identity = pair_ready_identity(before)
                reboot = _reboot_and_observe(device, target, "a" * 16, 1.0, expected_identity=identity)
                self.assertEqual(reboot["boot_id_after"], "b" * 16)
                self.assertEqual(reboot["ready_identity"], identity)
                self.assertEqual(device.send_command.call_args_list, [call("INFO"), call("REBOOT"), call("INFO")])
                universal = {**after, "peer_capacity": 4}
                del universal["fixed_role"]
                device.wait_for_event.side_effect = [requested, universal]
                with self.assertRaisesRegex(DmpTestError, "ready changed peer_capacity"):
                    _reboot_and_observe(device, target, "a" * 16, 1.0, expected_identity=identity)

    def test_manifest_deadline_is_loaded_as_two_attempt_retry_window(self):
        timing = load_retry2_initialization_deadline()
        self.assertEqual("TEST-DIRECT-SAMPLE-RETRY-2", timing["profile_id"])
        self.assertEqual(2, timing["attempts"])
        self.assertEqual(12000, timing["result_deadline_ms"])
        self.assertEqual(5, timing["retry_delay_ms"])
        self.assertEqual(24010, timing["init_deadline_ms"])

    def test_valid_rotation_records_next_reserved_epoch_and_peer_fence(self):
        result = validate_epoch_rotation_event(57, rotation_event(), 0x55667788)
        self.assertEqual(
            {"previous_epoch": 57, "reserved_epoch": 58, "sample_value": 0x55667788},
            result,
        )

    def test_rotation_with_missing_reservation_is_rejected(self):
        with self.assertRaisesRegex(DmpTestError, "reserve and activate exactly"):
            validate_epoch_rotation_event(
                57,
                rotation_event(reserved_epoch=0, new_epoch=0),
                0x55667788,
            )

    def test_rotation_with_old_peer_record_still_live_is_rejected(self):
        with self.assertRaisesRegex(DmpTestError, "close the single previous-epoch peer"):
            validate_epoch_rotation_event(
                57,
                rotation_event(peer_records_after=1),
                0x55667788,
            )

    def test_rotation_with_wrong_published_value_is_rejected(self):
        with self.assertRaisesRegex(DmpTestError, "requested SAMPLE-1 value"):
            validate_epoch_rotation_event(
                57,
                rotation_event(sample_value=1),
                0x55667788,
            )

    def test_busy_before_reservation_keeps_old_owner_active(self):
        event = {
            **rotation_event(),
            "status": "busy",
            "reserved_epoch": 0,
            "new_epoch": 0,
            "owner_active": True,
            "sample_published": False,
        }
        self.assertEqual(validate_busy_rotation_event(57, event, 0x55667788), 0)

    def test_busy_after_reservation_keeps_the_same_inactive_transition(self):
        event = {
            **rotation_event(),
            "status": "busy",
            "new_epoch": 0,
            "owner_active": False,
            "sample_published": False,
        }
        self.assertEqual(validate_busy_rotation_event(57, event, 0x55667788), 58)

    def test_busy_transition_that_changes_reserved_epoch_is_rejected(self):
        event = {
            **rotation_event(),
            "status": "busy",
            "reserved_epoch": 59,
            "new_epoch": 0,
            "owner_active": False,
            "sample_published": False,
        }
        with self.assertRaisesRegex(DmpTestError, "changed the active or reserved epoch"):
            validate_busy_rotation_event(57, event, 0x55667788)

    def test_live_pair_context_requires_current_owner_reservation_without_nvs_check(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pair_dir = Path(tmpdir)
            (pair_dir / "evidence.json").write_text(json.dumps({
                "result": "PASS",
                "test_mode": "authenticated-dmp-endpoint",
                "peer_count": 1,
                "s3_node_id": 10,
                "c3_node_id": 20,
                "nvs_check_performed": False,
                "session": SESSION,
                "s3_boot_id": "a" * 16,
                "c3_boot_id": "b" * 16,
                "sample1_owner_epoch": 58,
            }), encoding="utf-8")
            (pair_dir / "events_s3.jsonl").write_text(json.dumps({
                "host_unix_time_ns": 1792268149760891800,
                "side": "s3",
                "port": "COM37",
                "event": {
                    "event": "sample1_epoch_reserved",
                    "session": SESSION,
                    "epoch": 58,
                },
            }) + "\n", encoding="utf-8")

            pair, active_epoch = load_live_pair_context(pair_dir)

        self.assertEqual(active_epoch, 58)
        self.assertEqual(pair["sample1_owner_epoch"], active_epoch)

    def test_live_pair_context_rejects_nvs_check_that_consumed_owner_epoch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pair_dir = Path(tmpdir)
            (pair_dir / "evidence.json").write_text(json.dumps({
                "result": "PASS",
                "test_mode": "authenticated-dmp-endpoint",
                "peer_count": 1,
                "s3_node_id": 10,
                "c3_node_id": 20,
                "nvs_check_performed": False,
                "session": SESSION,
                "s3_boot_id": "a" * 16,
                "c3_boot_id": "b" * 16,
                "sample1_owner_epoch": 58,
            }), encoding="utf-8")
            (pair_dir / "events_s3.jsonl").write_text("\n".join(
                json.dumps({"side": "s3", "event": event}) for event in (
                    {"event": "sample1_epoch_reserved", "session": SESSION, "epoch": 58},
                    {"event": "nvs_epoch_check", "session": SESSION},
                )
            ) + "\n", encoding="utf-8")

            with self.assertRaisesRegex(DmpTestError, "extra NVS epoch"):
                load_live_pair_context(pair_dir)

    def test_stale_sample_read_acceptance_on_producer_is_detected(self):
        violation = stale_read_violation(
            [{"event": "rx_request", "session": SESSION, "service_id": 1}],
            [],
            SESSION,
        )
        self.assertIn("S3 accepted", violation)

    def test_stale_sample_read_result_on_reader_is_detected(self):
        violation = stale_read_violation(
            [],
            [{"event": "rx_result", "session": SESSION, "service_id": 1, "wire_status": 0}],
            SESSION,
        )
        self.assertIn("C3 received", violation)

    def test_unrelated_or_non_sample_events_do_not_count_as_stale_read_acceptance(self):
        self.assertIsNone(stale_read_violation(
            [{"event": "rx_request", "session": SESSION, "service_id": 2}],
            [{"event": "rx_result", "session": "ffffffffffffffff", "service_id": 1}],
            SESSION,
        ))

    def test_application_error_counts_as_acceptance_and_rejection_does_not(self):
        event = {"session": SESSION, "service_id": 1, "bytes": 0}
        self.assertIn("C3 received", stale_read_violation(
            [], [{**event, "event": "rx_application_error", "wire_status": 64}], SESSION,
        ))
        self.assertIsNone(stale_read_violation(
            [], [{**event, "event": "rx_request_rejected", "wire_status": 6}], SESSION,
        ))

    def test_post_restart_owner_and_nvs_check_advance_after_rotation(self):
        result = validate_persisted_epoch(
            {"previous_epoch": 56, "reserved_epoch": 58, "sample_value": 0x55667788},
            {**NVS_CHECK, "previous_epoch": 59, "reserved_epoch": 60},
            SESSION,
        )
        self.assertEqual(
            {
                "rotated_epoch": 58,
                "post_reboot_owner_epoch": 59,
                "post_reboot_check_reserved_epoch": 60,
            },
            result,
        )

    def test_post_restart_missing_nvs_persistence_is_rejected(self):
        with self.assertRaisesRegex(DmpTestError, "did not reserve from the epoch committed"):
            validate_persisted_epoch(
                {"previous_epoch": 56, "reserved_epoch": 58, "sample_value": 0x55667788},
                {**NVS_CHECK, "previous_epoch": 58, "reserved_epoch": 59},
                SESSION,
            )


if __name__ == "__main__":
    unittest.main()
