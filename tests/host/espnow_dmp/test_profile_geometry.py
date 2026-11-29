"""Host tests for exact manifest geometry, MTU separation, and SHA-256 digests."""

from __future__ import annotations

import hashlib
import json
import re
import sys
import unittest
from pathlib import Path
import subprocess

EMBEDDED_DIR = Path(__file__).resolve().parents[2] / "embedded" / "espnow_dmp"
PROFILES_DIR = Path(__file__).resolve().parents[3] / "profiles" / "deployments"
FIRMWARE_MAIN = EMBEDDED_DIR / "main" / "main.c"
TYPED_PROFILES = EMBEDDED_DIR / "qualification_profiles.h"
DMP_COMPONENT_CMAKE = Path(__file__).resolve().parents[2] / "embedded" / "components" / "dmp" / "CMakeLists.txt"
sys.path.insert(0, str(EMBEDDED_DIR))

from generate_profiles import FIXED_ROLES, fixed_retry2_rows, validate_manifest_bytes
from serial_dmp_common import (
    MULTI_PEER_PROFILE_HASH,
    RETRY_2_PROFILE_HASH,
    service2_frame_count,
    validate_ready_event,
)


class TestProfileGeometry(unittest.TestCase):
    def test_generated_embedded_profile_hashes_are_current(self):
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parents[3] /
                                 "tools" / "generate_embedded_profile_hashes.py"), "--check"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_generated_endpoint_and_runner_profile_inputs_are_current(self):
        result = subprocess.run(
            [sys.executable, str(EMBEDDED_DIR / "generate_profiles.py"), "--check"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fixed_roles_reject_other_valid_profile_families(self):
        unrelated = (PROFILES_DIR / "direct-nnpsk0.json").read_bytes()
        changed = json.loads((PROFILES_DIR / "test-direct-sample-retry-2-nnpsk0.json").read_bytes())
        changed["sample"]["init_attempts"] = 1
        for content in (unrelated, json.dumps(changed).encode()):
            document, report = validate_manifest_bytes(content)
            for role in FIXED_ROLES:
                with self.subTest(role=role, profile=document["profile"]["id"]):
                    with self.assertRaisesRegex(ValueError, "two-attempt SAMPLE-1 retry-2 profile"):
                        fixed_retry2_rows(role, document, report)

    def test_fixed_roles_reject_a_valid_second_active_association(self):
        changed = json.loads((PROFILES_DIR / "test-direct-sample-retry-2-nnpsk0.json").read_bytes())
        changed["security"]["active_per_pair"] = 2
        for charge in changed["resources"][0]["charges"]:
            if charge["component"] in ("association", "provider_retained"):
                charge["count"] += 1
        document, report = validate_manifest_bytes(json.dumps(changed).encode())
        for role in FIXED_ROLES:
            with self.subTest(role=role):
                with self.assertRaisesRegex(ValueError, "one pending, active and draining association"):
                    fixed_retry2_rows(role, document, report)

    def test_fixed_generator_preserves_authority_and_orients_each_context(self):
        document, report = validate_manifest_bytes(
            (PROFILES_DIR / "test-direct-sample-retry-2-nnpsk0.json").read_bytes()
        )
        with self.assertRaisesRegex(ValueError, "unsupported fixed retry-2 role"):
            fixed_retry2_rows("universal", document, report)
        self.assertIn(".node_id = { 10U, 20U },", TYPED_PROFILES.read_text(encoding="utf-8"))
        namespace = document["identity"]["namespace"]
        for role, local, remote in (("controller", 10, 20), ("peer", 20, 10)):
            with self.subTest(role=role):
                header = "\n".join(fixed_retry2_rows(role, document, report))
                self.assertIn(f".local = {{ .namespace_id = {namespace}U, .origin_id = {local}U }}", header)
                self.assertIn(f".peer = {{ .namespace_id = {namespace}U, .origin_id = {remote}U }}", header)

    def test_manifest_digests_match_constants(self):
        retry2_path = PROFILES_DIR / "test-direct-sample-retry-2-nnpsk0.json"
        multipeer_path = PROFILES_DIR / "test-direct-multi-peer-nnpsk0.json"
        digests_path = PROFILES_DIR / "digests.json"

        self.assertTrue(retry2_path.is_file(), f"Missing {retry2_path}")
        self.assertTrue(multipeer_path.is_file(), f"Missing {multipeer_path}")
        self.assertTrue(digests_path.is_file(), f"Missing {digests_path}")

        # Compute file SHA-256
        retry2_hash = hashlib.sha256(retry2_path.read_bytes()).hexdigest()
        multipeer_hash = hashlib.sha256(multipeer_path.read_bytes()).hexdigest()

        self.assertEqual(retry2_hash, RETRY_2_PROFILE_HASH)
        self.assertEqual(multipeer_hash, MULTI_PEER_PROFILE_HASH)

        digests_data = json.loads(digests_path.read_text(encoding="utf-8"))
        self.assertEqual(digests_data["manifests"]["test-direct-sample-retry-2-nnpsk0.json"], RETRY_2_PROFILE_HASH)
        self.assertEqual(digests_data["manifests"]["test-direct-multi-peer-nnpsk0.json"], MULTI_PEER_PROFILE_HASH)

    def test_embedded_composition_selects_the_installed_sec1_context(self):
        source = FIRMWARE_MAIN.read_text(encoding="utf-8")
        self.assertIn(".security_mode = DMP_PROFILE_SECURITY_SEC1,",
                      TYPED_PROFILES.read_text(encoding="utf-8"))
        self.assertIn("context.security = 1U;", source)
        self.assertIn("storage.maximum_grants = g_state.maximum_grants;", source)
        self.assertIn("storage.validate_data = dmp_sample1_validate_data;", source)
        self.assertIn("storage.read_time = hw_hs_now_ms;", source)
        self.assertIn("dmp_endpoint_init(&g_endpoint, &storage, now)", source)
        repository_root = Path(__file__).resolve().parents[3]
        endpoint_tests = (repository_root / "tests" / "endpoint" / "test_endpoint_sec.c").read_text(
            encoding="utf-8")
        self.assertIn("config->security_mode = DMP_PROFILE_SECURITY_SEC1;", endpoint_tests)
        self.assertIn("identity.security = 1U;", endpoint_tests)

    def test_retry_2_manifest_geometry(self):
        retry2_path = PROFILES_DIR / "test-direct-sample-retry-2-nnpsk0.json"
        data = json.loads(retry2_path.read_text(encoding="utf-8"))

        binding = data["binding"]
        self.assertEqual(binding["forward_mtu"], 256)
        self.assertEqual(binding["return_mtu"], 256)
        self.assertEqual(binding["encoded_mtu"], 263)

        limits = data["limits"]
        self.assertEqual(limits["peers"], 1)
        self.assertEqual(limits["message_bytes"], 1024)
        self.assertEqual(limits["chunk_bytes"], 64)
        self.assertEqual(limits["fragments"], 16)

        services = {s["id"]: s for s in data["services"]}
        self.assertIn(1, services)
        self.assertEqual(services[1]["request_bytes"], 1)
        self.assertEqual(services[1]["result_bytes"], 17)

    def test_embedded_profile_timing_matches_manifests(self):
        source = TYPED_PROFILES.read_text(encoding="utf-8")
        fields = (
            "frame_tx_ms",
            "queue_ms",
            "forward_delay_ms",
            "return_delay_ms",
            "receipt_delay_ms",
            "burst_span_ms",
            "feedback_guard_ms",
            "feedback_delay_ms",
            "response_timeout_ms",
            "send_horizon_ms",
            "max_bursts",
            "max_probes",
            "max_status",
            "jitter_ms",
            "record_margin_ms",
            "collect_ms",
            "assembly_ms",
            "dedup_ms",
            "rejection_ms",
            "result_cache_ms",
            "result_deadline_ms",
            "correlation_ms",
            "tombstone_ms",
            "late_result_ms",
            "receipt_limit",
            "data_local_lifetime_ms",
            "data_completion_ms",
            "data_settle_ms",
            "receipt_repeat_gap_ms",
        )
        retry2_path = PROFILES_DIR / "test-direct-sample-retry-2-nnpsk0.json"
        multi_path = PROFILES_DIR / "test-direct-multi-peer-nnpsk0.json"
        for profile_name, manifest_path in (
            ("retry-2", retry2_path),
            ("multi-peer", multi_path),
        ):
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            expected = {
                "frame_tx_ms": manifest["binding"]["frame_tx_ms"],
                **{field: manifest["timing"][field] for field in fields if field != "frame_tx_ms"},
            }
            self.assertEqual(set(expected), set(fields))
            profile_start = source.index(f'.name = "{profile_name}"')
            config_end = source.index(".service2_one_frame_bytes", profile_start)
            initializer = source[profile_start:config_end]
            for field, value in expected.items():
                assignment = rf"\.{field}\s*=\s*{value}U,"
                with self.subTest(profile=profile_name, field=field):
                    self.assertRegex(initializer, assignment)

    def test_service2_uses_one_frame_until_the_exact_data_mtu_boundary(self):
        for profile, chunk, fragment_count in (("retry-2", 64, 4), ("multi-peer", 128, 2)):
            with self.subTest(profile=profile):
                self.assertEqual(1, service2_frame_count(profile, 219, chunk))
                self.assertEqual(fragment_count, service2_frame_count(profile, 220, chunk))

    def test_embedded_handshake_buffers_cover_encoded_mtu(self):
        source = FIRMWARE_MAIN.read_text(encoding="utf-8")
        match = re.search(
            r"#define QUAL_STREAM_R_ENCODED_MTU_BYTES\s+(\d+)U",
            source,
        )
        self.assertIsNotNone(match)
        encoded_mtu = int(match.group(1))
        for manifest_name in (
            "test-direct-sample-retry-2-nnpsk0.json",
            "test-direct-multi-peer-nnpsk0.json",
        ):
            manifest = json.loads((PROFILES_DIR / manifest_name).read_text(encoding="utf-8"))
            self.assertEqual(encoded_mtu, manifest["binding"]["encoded_mtu"])
        self.assertRegex(
            source,
            r"uint8_t\s+hs_buffer_bytes\s*\[DMP_HS_TX_SLOT_MAX\]"
            r"\[QUAL_STREAM_R_ENCODED_MTU_BYTES\];",
        )

    def test_initial_embedded_peer_uses_endpoint_seeded_slot(self):
        source = FIRMWARE_MAIN.read_text(encoding="utf-8")
        register_start = source.index("        /* Register in DMP endpoint */")
        register_end = source.index("        /* Setup handshake structures for peer */", register_start)
        register_block = source[register_start:register_end]
        endpoint_source = (Path(__file__).resolve().parents[3] / "src" / "endpoint" / "endpoint.c").read_text(
            encoding="utf-8"
        )

        self.assertIn("if (peer_idx == 0U)", register_block)
        self.assertIn("out_handle = g_endpoint.peers[0].handle", register_block)
        self.assertIn("dmp_endpoint_add_peer(&g_endpoint", register_block)
        self.assertIn("endpoint->peers[0].live = 1U", endpoint_source)
        self.assertIn("endpoint->peer_count = 1U", endpoint_source)
        self.assertIn("endpoint->profile.peers <= 1U", endpoint_source)

    def test_qualification_build_exposes_handshake_schedule_failure_stage(self):
        component_cmake = DMP_COMPONENT_CMAKE.read_text(encoding="utf-8")
        project_cmake = (EMBEDDED_DIR / "CMakeLists.txt").read_text(encoding="utf-8")
        firmware = FIRMWARE_MAIN.read_text(encoding="utf-8")
        handshake = (Path(__file__).resolve().parents[3] / "src" / "security" / "handshake.c").read_text(
            encoding="utf-8"
        )

        self.assertIn("if(DMP_ESP_NOW_QUAL_DIAGNOSTICS)", component_cmake)
        self.assertIn("DMP_HANDSHAKE_QUAL_DIAGNOSTICS=1", component_cmake)
        self.assertIn("set(DMP_ESP_NOW_QUAL_DIAGNOSTICS ON CACHE BOOL", project_cmake)
        self.assertIn("dmp_handshake_qual_diagnostic", firmware)
        self.assertIn('"provider-write"', handshake)
        self.assertIn('"boot-epoch-hash"', handshake)
        self.assertIn("hs_cfg.budget = profile->handshake_budget;", firmware)
        self.assertIn(".episode_work = 2000U,", TYPED_PROFILES.read_text(encoding="utf-8"))

    def test_multi_peer_manifest_geometry(self):
        multipeer_path = PROFILES_DIR / "test-direct-multi-peer-nnpsk0.json"
        data = json.loads(multipeer_path.read_text(encoding="utf-8"))

        binding = data["binding"]
        self.assertEqual(binding["forward_mtu"], 256)
        self.assertEqual(binding["return_mtu"], 256)
        self.assertEqual(binding["encoded_mtu"], 263)

        limits = data["limits"]
        self.assertEqual(limits["peers"], 4)
        self.assertEqual(limits["message_bytes"], 4096)
        self.assertEqual(limits["chunk_bytes"], 128)
        self.assertEqual(limits["fragments"], 32)

        services = {s["id"]: s for s in data["services"]}
        self.assertIn(2, services)
        self.assertEqual(services[2]["request_bytes"], 4096)
        self.assertEqual(services[2]["result_bytes"], 4096)

    def test_distinct_mtu_reporting(self):
        event = {
            "event": "ready",
            "target": "esp32s3",
            "idf": "ESP-IDF v6.1",
            "firmware": "dmp-espnow-dmp/0.1",
            "boot_id": "a" * 16,
            "reset_reason": "power_on",
            "mac": "28:37:2f:75:5d:64",
            "channel": 1,
            "decoded_core_mtu_bytes": 256,
            "stream_r_encoded_mtu_bytes": 263,
            "espnow_v1_payload_mtu_bytes": 250,
            "espnow_v2_payload_mtu_bytes": 1470,
            "espnow_version": 2,
            "peer_capacity": 4,
            "test_mode": "authenticated-dmp-endpoint",
        }
        res = validate_ready_event(event, "esp32s3")
        self.assertEqual(res["decoded_core_mtu_bytes"], 256)
        self.assertEqual(res["stream_r_encoded_mtu_bytes"], 263)
        self.assertEqual(res["espnow_v1_payload_mtu_bytes"], 250)
        self.assertEqual(res["espnow_v2_payload_mtu_bytes"], 1470)
        self.assertEqual(res["espnow_version"], 2)


if __name__ == "__main__":
    unittest.main()
