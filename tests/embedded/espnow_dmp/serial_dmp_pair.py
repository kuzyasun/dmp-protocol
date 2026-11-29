#!/usr/bin/env python3
"""Hardware runner and event validator for authenticated DMP ESP-NOW S3/C3 pair.

Exercises:
1. Controller (S3) and Peer (C3) initialization and MTU / driver verification.
2. Station MAC and mutual unicast peer registration.
3. Monotonic SAMPLE-1 NVS epoch store and reservation check.
4. Real production SEC-1 Noise handshake establishment.
5. Authenticated SAMPLE-1 initialization READ request/response.
6. Authenticated Service-2 transfer up to the retry-2 profile limit of 1024 bytes
   with 64-byte DMP fragments.
7. Verification that frames fit within ESP-NOW v1 bounds while explicitly
   reporting decoded Core MTU 256, Stream R MTU 263, ESP-NOW v1 250, and ESP-NOW v2 1470.
8. Integrated target heap/stack/provider metrics, target handshake/epoch timing,
   and a diagnostic-only ESP-IDF RNG histogram on both boards.
"""

from __future__ import annotations

import argparse
import json
import secrets
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from serial_dmp_common import (
    DmpTestError,
    HostCommandLog,
    PAIR_CONTROLLER_NODE_ID,
    PAIR_PEER_NODE_ID,
    RETRY_2_PROFILE_HASH,
    SESSION_PATTERN,
    SerialDeviceSession,
    create_evidence_dir,
    default_serial_factory,
    matches_sample_read_outcome,
    pair_ready_identity,
    require_same_pair_ready_identity,
    require_sample_read_identity,
    require_sample_read_response,
    service2_frame_count,
    validate_nvs_check,
    validate_resources_event,
    validate_entropy_diagnostic_event,
    validate_retry2_pair_ready_event,
    wait_for_handshake_start,
    wait_for_handshake_pair,
)

DEFAULT_S3_PORT = "COM37"
DEFAULT_C3_PORT = "COM36"
PAIR_PROFILE_MAX_TRANSFER_BYTES = 1024
DEFAULT_TRANSFER_BYTES = PAIR_PROFILE_MAX_TRANSFER_BYTES
CHUNK_BYTES = 64


def _validate_pair_ready_events(
    events: Iterable[dict[str, Any]], side: str, target: str
) -> dict[str, Any]:
    readies = [validate_retry2_pair_ready_event(event, target)
               for event in events if event.get("event") == "ready"]
    if not readies:
        raise DmpTestError(f"{side.upper()} did not report ready")
    first = readies[0]
    identity = pair_ready_identity(first)
    for ready in readies[1:]:
        require_same_pair_ready_identity(identity, pair_ready_identity(ready), side)
        for field in ("boot_id", "reset_reason", "espnow_version", "entropy_ready"):
            if first.get(field) != ready.get(field):
                raise DmpTestError(f"{side.upper()} ready changed {field}: "
                                   f"{first.get(field)!r} to {ready.get(field)!r}")
    return first


def load_pair_ready_identities(result: dict[str, Any], run_dir: Path) -> dict[str, dict[str, Any]]:
    """Recover board and firmware identity from the summary or historical ready logs."""
    identities = result.get("ready_identity", {})
    if not isinstance(identities, dict):
        raise DmpTestError("Pair evidence has invalid ready_identity")
    recovered = {}
    for side, target in (("s3", "esp32s3"), ("c3", "esp32c3")):
        known = {"target": target}
        mac = result.get(f"{side}_mac")
        if isinstance(mac, str):
            known["mac"] = mac.lower()
        if side in identities:
            identity = identities[side]
            if not isinstance(identity, dict) or not {"target", "mac", "peer_capacity", "fixed_role"} <= identity.keys():
                raise DmpTestError(f"Pair evidence has invalid {side.upper()} ready identity")
            require_same_pair_ready_identity(known, identity, side)
            known.update(identity)

        path = run_dir / f"events_{side}.jsonl"
        try:
            events = []
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise DmpTestError(f"{path} contains a non-object JSON record")
                event = record.get("event")
                events.append(event if isinstance(event, dict) else record)
        except FileNotFoundError:
            events = []
        except (OSError, json.JSONDecodeError) as error:
            raise DmpTestError(f"Cannot read ready evidence from {path}: {error}") from error
        if any(event.get("event") == "ready" for event in events):
            ready = _validate_pair_ready_events(events, side, target)
            if ready["boot_id"] != result.get(f"{side}_boot_id"):
                raise DmpTestError(f"{side.upper()} summary boot identity disagrees with ready evidence")
            reset_reason_key = f"{side}_reset_reason"
            if reset_reason_key in result and ready["reset_reason"] != result[reset_reason_key]:
                raise DmpTestError(f"{side.upper()} summary reset reason disagrees with ready evidence")
            identity = pair_ready_identity(ready)
            try:
                require_same_pair_ready_identity(known, identity, side)
            except DmpTestError as error:
                raise DmpTestError(f"Pair summary identity disagrees with ready evidence: {error}") from error
            known.update(identity)
        recovered[side] = known
    return recovered


def validate_dmp_pair_events(
    tagged_events: Iterable[tuple[str, dict[str, Any]]],
    bytes_to_transfer: int,
    session: str,
    count: int = 1,
    bidirectional: bool = False,
    require_nvs_check: bool = True,
) -> dict[str, Any]:
    """Validate authenticated pair evidence from S3 controller and C3 peer."""
    if not SESSION_PATTERN.match(session):
        raise DmpTestError(f"Session token must be 16 lowercase hex characters, got {session!r}")
    if bytes_to_transfer <= 0 or bytes_to_transfer > PAIR_PROFILE_MAX_TRANSFER_BYTES:
        raise DmpTestError(
            "retry-2 pair profile supports Service-2 payloads from 1 through "
            f"{PAIR_PROFILE_MAX_TRANSFER_BYTES} bytes"
        )

    by_side: dict[str, list[dict[str, Any]]] = {"s3": [], "c3": []}
    for side, event in tagged_events:
        if side in by_side and (event.get("event") == "ready" or event.get("session") == session):
            by_side[side].append(event)

    for side in ("s3", "c3"):
        failures = [
            e for e in by_side[side]
            if e.get("event") == "handshake_failed"
            or (e.get("event") == "error" and e.get("status") == "fail_closed")
        ]
        if failures:
            raise DmpTestError(f"{side.upper()} handshake failed: {failures[-1].get('reason', 'unspecified')}")

    s3_ready = _validate_pair_ready_events(by_side["s3"], "s3", "esp32s3")
    c3_ready = _validate_pair_ready_events(by_side["c3"], "c3", "esp32c3")

    s3_mac = str(s3_ready["mac"]).lower()
    c3_mac = str(c3_ready["mac"]).lower()
    if s3_mac == c3_mac:
        raise DmpTestError(f"S3 and C3 reported identical MAC address: {s3_mac}")

    # Validate session_set
    for side in ("s3", "c3"):
        sessions = [e for e in by_side[side] if e.get("event") == "session_set"]
        if len(sessions) != 1 or sessions[0].get("session") != session:
            raise DmpTestError(f"{side.upper()} did not confirm session {session}")

    # Validate role_set
    s3_roles = [e for e in by_side["s3"] if e.get("event") == "role_set"]
    if not s3_roles or s3_roles[-1].get("role") != "controller":
        raise DmpTestError("S3 did not confirm role 'controller'")
    if s3_roles[-1].get("profile") != "retry-2":
        raise DmpTestError(f"S3 did not use profile 'retry-2', got {s3_roles[-1].get('profile')!r}")
    if s3_roles[-1].get("profile_hash") != RETRY_2_PROFILE_HASH:
        raise DmpTestError(
            f"S3 profile hash mismatch: got {s3_roles[-1].get('profile_hash')!r}, expected {RETRY_2_PROFILE_HASH}"
        )
    if s3_roles[-1].get("node_id") is None:
        raise DmpTestError("S3 node_id missing from role_set")
    if s3_roles[-1].get("node_id") != PAIR_CONTROLLER_NODE_ID:
        raise DmpTestError(f"S3 node_id mismatch: got {s3_roles[-1].get('node_id')}, expected {PAIR_CONTROLLER_NODE_ID}")
    if s3_roles[-1].get("handshake_scratch_slots") != 1:
        raise DmpTestError("S3 retry-2 profile must report one handshake scratch slot")

    c3_roles = [e for e in by_side["c3"] if e.get("event") == "role_set"]
    if not c3_roles or c3_roles[-1].get("role") != "peer":
        raise DmpTestError("C3 did not confirm role 'peer'")
    if c3_roles[-1].get("profile") != "retry-2":
        raise DmpTestError(f"C3 did not use profile 'retry-2', got {c3_roles[-1].get('profile')!r}")
    if c3_roles[-1].get("profile_hash") != RETRY_2_PROFILE_HASH:
        raise DmpTestError(
            f"C3 profile hash mismatch: got {c3_roles[-1].get('profile_hash')!r}, expected {RETRY_2_PROFILE_HASH}"
        )
    if c3_roles[-1].get("node_id") is None:
        raise DmpTestError("C3 node_id missing from role_set")
    if c3_roles[-1].get("node_id") != PAIR_PEER_NODE_ID:
        raise DmpTestError(f"C3 node_id mismatch: got {c3_roles[-1].get('node_id')}, expected {PAIR_PEER_NODE_ID}")
    if c3_roles[-1].get("handshake_scratch_slots") != 1:
        raise DmpTestError("C3 retry-2 profile must report one handshake scratch slot")

    # Validate peer_added
    s3_peers = [e for e in by_side["s3"] if e.get("event") == "peer_added"]
    if not any(str(e.get("peer_mac", "")).lower() == c3_mac and e.get("node_id") == 20 for e in s3_peers):
        raise DmpTestError("S3 did not add C3 (node 20) as peer")

    c3_peers = [e for e in by_side["c3"] if e.get("event") == "peer_added"]
    if not any(str(e.get("peer_mac", "")).lower() == s3_mac and e.get("node_id") == 10 for e in c3_peers):
        raise DmpTestError("C3 did not add S3 (node 10) as peer")

    # Both the endpoint and handshake adapter use Stream R over the same
    # packet transport. Require each handshake adapter's separate sync to be
    # transmitted after both sides have registered the peer.
    for side in ("s3", "c3"):
        sync_events = [
            e for e in by_side[side]
            if e.get("event") == "handshake_stream_sync_done"
            and e.get("session") == session
            and e.get("status") == "success"
            and e.get("peer_handle") == 0
        ]
        if not sync_events:
            raise DmpTestError(f"{side.upper()} did not synchronize the handshake Stream R binding")

    # Validate NVS check on S3 producer
    s3_nvs = [e for e in by_side["s3"] if e.get("event") == "nvs_epoch_check"]
    if require_nvs_check and not s3_nvs:
        raise DmpTestError("S3 producer did not report NVS epoch check")
    if not require_nvs_check and s3_nvs:
        raise DmpTestError("S3 unexpectedly ran NVS_CHECK while preparing a live epoch transition")
    for nvs_ev in s3_nvs:
        validate_nvs_check(nvs_ev, session)
        elapsed_us = nvs_ev.get("elapsed_us")
        if not isinstance(elapsed_us, int) or isinstance(elapsed_us, bool) or elapsed_us <= 0:
            raise DmpTestError("S3 NVS epoch check is missing a positive target elapsed_us measurement")

    epoch_events = [
        e for e in by_side["s3"]
        if e.get("event") == "sample1_epoch_reserved" and e.get("session") == session
    ]
    if not epoch_events or not isinstance(epoch_events[-1].get("elapsed_us"), int) or epoch_events[-1]["elapsed_us"] <= 0:
        raise DmpTestError("S3 owner epoch reservation is missing target elapsed_us evidence")
    current_owner_epoch = epoch_events[-1].get("epoch")
    if not isinstance(current_owner_epoch, int) or isinstance(current_owner_epoch, bool) or current_owner_epoch <= 0:
        raise DmpTestError("S3 owner epoch reservation is missing a positive epoch value")

    # Validate Handshake
    s3_hs_start = [e for e in by_side["s3"] if e.get("event") == "handshake_started"]
    if not s3_hs_start:
        raise DmpTestError("S3 initiator did not start handshake")

    s3_hs_done = [e for e in by_side["s3"] if e.get("event") == "handshake_done"]
    if not s3_hs_done or s3_hs_done[-1].get("status") != "success":
        raise DmpTestError("S3 did not complete handshake with status success")

    c3_hs_done = [e for e in by_side["c3"] if e.get("event") == "handshake_done"]
    if not c3_hs_done or c3_hs_done[-1].get("status") != "success":
        raise DmpTestError("C3 did not complete handshake with status success")
    handshake_elapsed_us: dict[str, int] = {}
    for side, handshake_events in (("s3", s3_hs_done), ("c3", c3_hs_done)):
        elapsed_us = handshake_events[-1].get("elapsed_us") if handshake_events else None
        if not isinstance(elapsed_us, int) or isinstance(elapsed_us, bool) or elapsed_us <= 0:
            raise DmpTestError(f"{side.upper()} handshake completion is missing target elapsed_us evidence")
        handshake_elapsed_us[side] = elapsed_us

    c3_ready_submits = [e for e in by_side["c3"] if e.get("event") == "handshake_ready_submit"]
    if not any(e.get("accepted") is True for e in c3_ready_submits):
        raise DmpTestError("C3 did not accept protected READY transport submission")

    # Validate SAMPLE-1 read on C3 reader
    sample_submits = [e for e in by_side["c3"] if e.get("event") == "sample_read_submitted"]
    if not sample_submits:
        raise DmpTestError("C3 reader did not submit SAMPLE-1 READ request")
    if sample_submits[-1].get("status") != 0:
        raise DmpTestError(
            "C3 SAMPLE-1 READ submission failed with DMP status "
            f"{sample_submits[-1].get('status')!r}"
        )
    require_sample_read_identity(sample_submits[-1], "C3")

    sample_results = [e for e in by_side["c3"] if matches_sample_read_outcome(e, sample_submits[-1])]
    for outcome in sample_results:
        require_sample_read_response(outcome, "C3")
    if len(sample_results) > 1:
        raise DmpTestError("C3 reader must receive exactly one SAMPLE-1 outcome per READ")
    if not sample_results or sample_results[0].get("wire_status") != 0:
        raise DmpTestError("C3 reader did not receive successful SAMPLE-1 result")
    if sample_results[0].get("bytes") != 17:
        raise DmpTestError(
            f"SAMPLE-1 READ result bytes mismatch: expected 17 (DMP_SAMPLE1_READ_BYTES), got {sample_results[0].get('bytes')}"
        )
    decoded_sample_results = [
        e for e in by_side["c3"]
        if e.get("event") == "sample1_read_result" and e.get("session") == session
    ]
    if len(decoded_sample_results) != 1:
        raise DmpTestError(
            f"Expected one decoded SAMPLE-1 READ result, got {len(decoded_sample_results)}"
        )
    decoded_sample = decoded_sample_results[0]
    if require_nvs_check:
        current_owner_epoch = s3_nvs[-1].get("previous_epoch")
    if decoded_sample.get("epoch") != current_owner_epoch:
        raise DmpTestError(
            "SAMPLE-1 READ did not return the current owner epoch: "
            f"got {decoded_sample.get('epoch')!r}, expected {current_owner_epoch!r}"
        )
    if decoded_sample.get("sample_index") != 1 or decoded_sample.get("sample_value") != 0x11223344:
        raise DmpTestError("SAMPLE-1 READ returned an unexpected sample index or value")

    # Validate Service-2 transfer
    expected_fragments = service2_frame_count("retry-2", bytes_to_transfer, CHUNK_BYTES)
    s3_transfers_started = [e for e in by_side["s3"] if e.get("event") == "transfer_started"]
    if len(s3_transfers_started) != count:
        raise DmpTestError(
            f"S3 transfer_started count mismatch: got {len(s3_transfers_started)}, expected {count}"
        )
    for ev in s3_transfers_started:
        if ev.get("bytes") != bytes_to_transfer:
            raise DmpTestError(f"S3 did not report transfer_started for {bytes_to_transfer} bytes")
        if ev.get("chunk_bytes") != CHUNK_BYTES or ev.get("fragments") != expected_fragments:
            raise DmpTestError("S3 transfer geometry does not match the retry-2 profile")

    c3_assembled = [
        e for e in by_side["c3"]
        if e.get("event") == "rx_assembled" and e.get("service_id") == 2
    ]
    if len(c3_assembled) != count:
        raise DmpTestError(
            f"C3 rx_assembled count mismatch: got {len(c3_assembled)}, expected {count}"
        )

    for ev in c3_assembled:
        if ev.get("bytes") != bytes_to_transfer:
            raise DmpTestError(f"C3 did not assemble Service-2 transfer of {bytes_to_transfer} bytes")
        if ev.get("chunk_bytes") != CHUNK_BYTES:
            raise DmpTestError("C3 assembly chunk size does not match the retry-2 profile")
        if ev.get("fragments") != expected_fragments:
            raise DmpTestError(
                f"Fragment count mismatch on C3: expected {expected_fragments}, got {ev.get('fragments')}"
            )
        if ev.get("payload_match") is not True:
            raise DmpTestError("Assembled Service-2 payload on C3 does not match expected deterministic pattern")

    s3_assembled = [
        e for e in by_side["s3"]
        if e.get("event") == "rx_assembled" and e.get("service_id") == 2
    ]
    if bidirectional:
        c3_transfers_started = [e for e in by_side["c3"] if e.get("event") == "transfer_started"]
        if len(c3_transfers_started) != count:
            raise DmpTestError(
                f"C3 transfer_started count mismatch: got {len(c3_transfers_started)}, expected {count}"
            )
        for ev in c3_transfers_started:
            if ev.get("bytes") != bytes_to_transfer:
                raise DmpTestError(f"C3 did not report transfer_started for {bytes_to_transfer} bytes")
            if ev.get("chunk_bytes") != CHUNK_BYTES or ev.get("fragments") != expected_fragments:
                raise DmpTestError("C3 transfer geometry does not match the retry-2 profile")
        if len(s3_assembled) != count:
            raise DmpTestError(
                f"S3 rx_assembled count mismatch: got {len(s3_assembled)}, expected {count}"
            )
        for ev in s3_assembled:
            if ev.get("bytes") != bytes_to_transfer:
                raise DmpTestError(f"S3 did not assemble Service-2 transfer of {bytes_to_transfer} bytes")
            if ev.get("chunk_bytes") != CHUNK_BYTES:
                raise DmpTestError("S3 assembly chunk size does not match the retry-2 profile")
            if ev.get("fragments") != expected_fragments:
                raise DmpTestError(
                    f"Fragment count mismatch on S3: expected {expected_fragments}, got {ev.get('fragments')}"
                )
            if ev.get("payload_match") is not True:
                raise DmpTestError("Assembled Service-2 payload on S3 does not match expected deterministic pattern")

    # Native v2 frame validation
    v2_emitted = [e for e in by_side["s3"] + by_side["c3"] if e.get("event") == "v2_frame_emitted"]
    if not v2_emitted:
        raise DmpTestError("No native v2 frame emission recorded")
    for ev in v2_emitted:
        if ev.get("decoded_bytes") != 256:
            raise DmpTestError(f"v2 frame emitted decoded bytes mismatch: expected 256, got {ev.get('decoded_bytes')}")
        enc = ev.get("encoded_bytes", 0)
        if not (250 < enc <= 263):
            raise DmpTestError(f"v2 frame emitted encoded bytes not in (250, 263]: got {enc}")
        if ev.get("authenticated") is not False:
            raise DmpTestError("v2 frame emitted must report authenticated=false")

    v2_received = [e for e in by_side["s3"] + by_side["c3"] if e.get("event") == "v2_frame_received"]
    if not v2_received:
        raise DmpTestError("No native v2 frame reception recorded")
    for ev in v2_received:
        if ev.get("decoded_bytes") != 256:
            raise DmpTestError(f"v2 frame received decoded bytes mismatch: expected 256, got {ev.get('decoded_bytes')}")
        enc = ev.get("encoded_bytes", 0)
        if not (250 < enc <= 263):
            raise DmpTestError(f"v2 frame received encoded bytes not in (250, 263]: got {enc}")
        if ev.get("authenticated") is not False:
            raise DmpTestError("v2 frame received must report authenticated=false")
        if ev.get("classification") != "raw-v2-capability-probe":
            raise DmpTestError(
                f"v2 frame received classification mismatch: expected 'raw-v2-capability-probe', got {ev.get('classification')!r}"
            )

    v2_tx_done = [e for e in by_side["s3"] if e.get("event") == "v2_frame_tx_done"]
    if not v2_tx_done or v2_tx_done[-1].get("status") != "success":
        raise DmpTestError("S3 raw v2 capability probe did not complete its transport send")

    resource_samples: dict[str, dict[str, Any]] = {}
    entropy_samples: dict[str, dict[str, Any]] = {}
    for side, target in (("s3", "esp32s3"), ("c3", "esp32c3")):
        resource_events = [e for e in by_side[side] if e.get("event") == "resources"]
        if not resource_events:
            raise DmpTestError(f"{side.upper()} did not report integrated target resources")
        resource_samples[side] = validate_resources_event(resource_events[-1], target, session)
        entropy_events = [e for e in by_side[side] if e.get("event") == "entropy_diagnostic"]
        if not entropy_events:
            raise DmpTestError(f"{side.upper()} did not report target entropy diagnostic")
        entropy_samples[side] = validate_entropy_diagnostic_event(entropy_events[-1], session)

    # Frame size validation
    tx_frames = [e for e in by_side["s3"] + by_side["c3"] if e.get("event") == "tx_done"]
    frame_bytes_list = [e.get("frame_bytes") for e in tx_frames if isinstance(e.get("frame_bytes"), int)]
    for ev in v2_emitted:
        if isinstance(ev.get("encoded_bytes"), int):
            frame_bytes_list.append(ev["encoded_bytes"])
    max_frame = max(frame_bytes_list) if frame_bytes_list else 0
    if max_frame > 263:
        raise DmpTestError(f"Observed frame size {max_frame} exceeds Stream R MTU cap of 263 bytes")
    if max_frame <= 250:
        raise DmpTestError(
            f"Observed max frame {max_frame} did not exceed ESP-NOW v1 cap of 250 bytes; "
            "ESP-NOW v2 larger-payload capability was not exercised"
        )

    return {
        "result": "PASS",
        "test_mode": "authenticated-dmp-endpoint",
        "nvs_check_performed": require_nvs_check,
        "session": session,
        "s3_mac": s3_mac,
        "c3_mac": c3_mac,
        "s3_boot_id": s3_ready["boot_id"],
        "c3_boot_id": c3_ready["boot_id"],
        "s3_reset_reason": s3_ready["reset_reason"],
        "c3_reset_reason": c3_ready["reset_reason"],
        "ready_identity": {"s3": pair_ready_identity(s3_ready), "c3": pair_ready_identity(c3_ready)},
        "s3_node_id": 10,
        "c3_node_id": 20,
        "peer_count": 1,
        "handshake_scratch_slots": 1,
        "target_handshake_elapsed_us": handshake_elapsed_us,
        "target_resources": resource_samples,
        "target_entropy_diagnostics": entropy_samples,
        "sample1_read_result": {
            "epoch": decoded_sample["epoch"],
            "sample_index": decoded_sample["sample_index"],
            "sample_value": decoded_sample["sample_value"],
        },
        "sample1_owner_epoch": current_owner_epoch,
        "energy_measurement": {
            "captured": False,
            "reason": "No inline or external current monitor is configured for this run",
        },
        "channel": s3_ready["channel"],
        "transfer_bytes": bytes_to_transfer,
        "pair_profile_max_transfer_bytes": PAIR_PROFILE_MAX_TRANSFER_BYTES,
        "chunk_bytes": CHUNK_BYTES,
        "fragments": expected_fragments,
        "max_observed_frame_bytes": max_frame,
        "decoded_core_mtu_bytes": 256,
        "stream_r_encoded_mtu_bytes": 263,
        "espnow_v1_payload_mtu_bytes": 250,
        "espnow_v2_payload_mtu_bytes": 1470,
        "claims": {
            "authenticated_traffic": (
                "authenticated SEC-1 Noise handshake, SAMPLE-1 NVS epoch reservation, "
                f"protected Service-2 {bytes_to_transfer}B transfer"
                + ("; separate NVS_CHECK performed" if require_nvs_check else "; NVS_CHECK omitted to preserve the live epoch owner")
            ),
            "unauthenticated_probe": (
                "raw-v2-capability-probe 256B frame exchange without session key authentication"
            ),
        },
        "authenticated_claim": (
            "authenticated SEC-1 Noise handshake, SAMPLE-1 NVS epoch reservation, "
            f"protected Service-2 {bytes_to_transfer}B transfer"
            + ("; separate NVS_CHECK performed" if require_nvs_check else "; NVS_CHECK omitted to preserve the live epoch owner")
        ),
        "unauthenticated_claim": (
            "raw-v2-capability-probe 256B frame exchange without session key authentication"
        ),
        "security_claim": (
            "authenticated SEC-1 Noise handshake, SAMPLE-1 NVS epoch reservation, "
            f"protected Service-2 {bytes_to_transfer}B transfer; "
            "distinct unauthenticated raw-v2-capability-probe"
            + ("; separate NVS_CHECK performed" if require_nvs_check else "; NVS_CHECK omitted to preserve the live epoch owner")
        ),
    }


def run_dmp_pair(
    s3_port: str,
    c3_port: str,
    count: int = 1,
    transfer_bytes: int = DEFAULT_TRANSFER_BYTES,
    evidence_dir: Path | str | None = None,
    timeout: float = 25.0,
    serial_factory: Callable[..., Any] | None = None,
    run_nvs_check: bool = True,
    *,
    expected_ready: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run the pair, optionally binding setup to both observed post-reset boots."""
    if not s3_port or not isinstance(s3_port, str) or not s3_port.strip():
        raise DmpTestError("Explicit S3 serial port is required")
    if not c3_port or not isinstance(c3_port, str) or not c3_port.strip():
        raise DmpTestError("Explicit C3 serial port is required")
    if s3_port.strip().lower() == c3_port.strip().lower():
        raise DmpTestError(f"S3 and C3 cannot use duplicate serial port {s3_port!r}")
    if transfer_bytes <= 0 or transfer_bytes > PAIR_PROFILE_MAX_TRANSFER_BYTES:
        raise DmpTestError(
            "retry-2 pair profile supports Service-2 payloads from 1 through "
            f"{PAIR_PROFILE_MAX_TRANSFER_BYTES} bytes"
        )

    factory = serial_factory or default_serial_factory
    session = secrets.token_hex(8)
    ev_dir = create_evidence_dir(evidence_dir, prefix="pair")
    cmd_log = HostCommandLog(ev_dir / "commands.log")

    s3_dev: SerialDeviceSession | None = None
    c3_dev: SerialDeviceSession | None = None
    try:
        s3_raw = factory(s3_port, baudrate=115200, timeout=1.0)
        c3_raw = factory(c3_port, baudrate=115200, timeout=1.0)
        s3_dev = SerialDeviceSession(
            "s3", s3_port, s3_raw, ev_dir, cmd_log, expected_session=session
        )
        c3_dev = SerialDeviceSession(
            "c3", c3_port, c3_raw, ev_dir, cmd_log, expected_session=session
        )

        # 1. INFO: Verify target readiness and extract MAC addresses
        s3_info_start = s3_dev.event_count if expected_ready else 0
        c3_info_start = c3_dev.event_count if expected_ready else 0
        s3_dev.send_command("INFO")
        c3_dev.send_command("INFO")
        s3_dev.wait_for_event(
            lambda e: e.get("event") == "ready",
            timeout=timeout,
            desc="ready on S3",
            start_index=s3_info_start,
        )
        c3_dev.wait_for_event(
            lambda e: e.get("event") == "ready",
            timeout=timeout,
            desc="ready on C3",
            start_index=c3_info_start,
        )
        s3_ready = _validate_pair_ready_events(s3_dev.get_events(), "s3", "esp32s3")
        c3_ready = _validate_pair_ready_events(c3_dev.get_events(), "c3", "esp32c3")
        if expected_ready:
            for side, ready in (("s3", s3_ready), ("c3", c3_ready)):
                expected = expected_ready[side]
                require_same_pair_ready_identity(expected, pair_ready_identity(ready), side)
                if ready["boot_id"] != expected["boot_id"]:
                    raise DmpTestError(f"{side.upper()} pair run boot identity does not match restart preflight")
        s3_mac = str(s3_ready["mac"]).lower()
        c3_mac = str(c3_ready["mac"]).lower()
        if s3_mac == c3_mac:
            raise DmpTestError(f"S3 and C3 reported duplicate MAC: {s3_mac}")

        # 2. SESSION: Establish matching session token
        s3_dev.send_command(f"SESSION {session}")
        c3_dev.send_command(f"SESSION {session}")
        s3_dev.wait_for_event(
            lambda e: e.get("event") == "session_set" and e.get("session") == session,
            timeout=timeout,
            desc="session_set on S3",
        )
        c3_dev.wait_for_event(
            lambda e: e.get("event") == "session_set" and e.get("session") == session,
            timeout=timeout,
            desc="session_set on C3",
        )

        # 3. ROLE: S3 controller (node 10), C3 peer/reader (node 20)
        s3_dev.send_command(f"ROLE controller retry-2 {PAIR_CONTROLLER_NODE_ID} 1")
        s3_dev.wait_for_event(
            lambda e: e.get("event") == "role_set" and e.get("session") == session,
            timeout=timeout,
            desc="role_set on S3",
        )
        c3_dev.send_command(f"ROLE peer retry-2 {PAIR_PEER_NODE_ID} 1")
        c3_dev.wait_for_event(
            lambda e: e.get("event") == "role_set" and e.get("session") == session,
            timeout=timeout,
            desc="role_set on C3",
        )

        # 4. PEER: S3 registers remote node 20; C3 registers remote node 10
        s3_dev.send_command(f"PEER {c3_mac} {PAIR_PEER_NODE_ID}")
        s3_dev.wait_for_event(
            lambda e: e.get("event") == "peer_added" and e.get("session") == session,
            timeout=timeout,
            desc="peer_added on S3",
        )
        c3_dev.send_command(f"PEER {s3_mac} {PAIR_CONTROLLER_NODE_ID}")
        c3_dev.wait_for_event(
            lambda e: e.get("event") == "peer_added" and e.get("session") == session,
            timeout=timeout,
            desc="peer_added on C3",
        )

        # 5. Synchronize each per-peer handshake Stream R adapter only after
        # both devices know the peer MAC and can consume the one-byte delimiter.
        s3_dev.send_command("HS_SYNC 0")
        s3_dev.wait_for_event(
            lambda e: e.get("event") == "handshake_stream_sync_done"
            and e.get("session") == session and e.get("peer_handle") == 0
            and e.get("status") == "success",
            timeout=timeout,
            desc="handshake Stream R sync on S3",
        )
        c3_dev.send_command("HS_SYNC 0")
        c3_dev.wait_for_event(
            lambda e: e.get("event") == "handshake_stream_sync_done"
            and e.get("session") == session and e.get("peer_handle") == 0
            and e.get("status") == "success",
            timeout=timeout,
            desc="handshake Stream R sync on C3",
        )

        # Confirm the S3 command queue remains responsive after the async sync
        # completion. This distinguishes a command-loop stall from a handshake
        # scheduling or transport failure in physical evidence.
        s3_info_start = s3_dev.event_count
        s3_dev.send_command("INFO")
        s3_dev.wait_for_event(
            lambda e: e.get("event") == "ready",
            timeout=timeout,
            desc="S3 command-channel INFO response after Stream R sync",
            start_index=s3_info_start,
        )
        _validate_pair_ready_events(s3_dev.get_events(), "s3", "esp32s3")
        _validate_pair_ready_events(c3_dev.get_events(), "c3", "esp32c3")

        # 6. Handshake triggered at S3
        s3_dev.send_command("HANDSHAKE 0")
        wait_for_handshake_start(
            s3_dev,
            session,
            timeout=timeout,
            desc="handshake_started on S3",
            peer_handle=0,
        )
        wait_for_handshake_pair(
            s3_dev, c3_dev, session, timeout, "pair handshake", 0, 0
        )

        # 6. Producer NVS check at S3. A live epoch-transition run omits this
        # extra reservation so the active owner remains the newest durable epoch.
        if run_nvs_check:
            s3_dev.send_command("NVS_CHECK")
            s3_dev.wait_for_event(
                lambda e: e.get("event") == "nvs_epoch_check" and e.get("session") == session,
                timeout=timeout,
                desc="nvs_epoch_check on S3",
            )

        # 7. SAMPLE_READ on C3 reader
        s3_sample_start = s3_dev.event_count
        c3_sample_start = c3_dev.event_count
        c3_dev.send_command("SAMPLE_READ 0")
        sample_submit = c3_dev.wait_for_event(
            lambda e: e.get("event") == "sample_read_submitted" and e.get("session") == session,
            timeout=timeout,
            desc="sample_read_submitted on C3",
            start_index=c3_sample_start,
        )
        if sample_submit.get("status") != 0:
            raise DmpTestError(
                "C3 SAMPLE-1 READ submission failed with DMP status "
                f"{sample_submit.get('status')!r}"
            )
        require_sample_read_identity(sample_submit, "C3")
        sample_result = c3_dev.wait_for_event(
            lambda e: matches_sample_read_outcome(e, sample_submit),
            timeout=timeout,
            desc="SAMPLE-1 READ outcome on C3",
            start_index=c3_sample_start,
        )
        require_sample_read_response(sample_result, "C3")
        if sample_result.get("wire_status") != 0 or sample_result.get("bytes") != 17:
            raise DmpTestError("C3 SAMPLE-1 READ returned an unsuccessful or malformed result")
        s3_sample_request = s3_dev.wait_for_event(
            lambda e: (
                e.get("event") == "rx_request"
                and e.get("session") == session
                and e.get("peer_handle") == 0
                and e.get("service_id") == 1
            ),
            timeout=timeout,
            desc="SAMPLE-1 READ request on S3",
            start_index=s3_sample_start,
        )
        s3_events_after_request = s3_dev.get_events()
        s3_request_index = next(
            index for index in range(s3_sample_start, len(s3_events_after_request))
            if s3_events_after_request[index] is s3_sample_request
        )
        s3_sample_tx = s3_dev.wait_for_event(
            lambda e: (
                e.get("event") == "tx_done"
                and e.get("session") == session
                and e.get("peer_handle") == 0
            ),
            timeout=timeout,
            desc="SAMPLE-1 response TX completion on S3",
            start_index=s3_request_index + 1,
        )
        if s3_sample_tx.get("status") != "success" or s3_sample_tx.get("transport_outcome") != "transmitted":
            raise DmpTestError("S3 SAMPLE-1 response transport did not complete successfully")

        # 8. Unauthenticated V2_FRAME probe separately
        s3_v2_start = s3_dev.event_count
        s3_dev.send_command("V2_FRAME 0")
        s3_v2_event = s3_dev.wait_for_event(
            lambda e: e.get("event") in ("v2_frame_emitted", "v2_frame_failed")
            and e.get("session") == session,
            timeout=timeout,
            desc="V2_FRAME probe submission on S3",
            start_index=s3_v2_start,
        )
        if s3_v2_event.get("event") != "v2_frame_emitted":
            raise DmpTestError(
                "S3 V2_FRAME probe submission failed: "
                f"{s3_v2_event.get('reason', 'unknown reason')}"
            )
        c3_dev.wait_for_event(
            lambda e: e.get("event") == "v2_frame_received" and e.get("session") == session,
            timeout=timeout,
            desc="v2_frame_received on C3",
        )
        s3_v2_tx = s3_dev.wait_for_event(
            lambda e: e.get("event") == "v2_frame_tx_done" and e.get("session") == session,
            timeout=timeout,
            desc="v2_frame_tx_done on S3",
        )
        if s3_v2_tx.get("status") != "success":
            raise DmpTestError("S3 raw v2 capability probe transport send failed")

        # 9. Authenticated Service-2 bidirectional transfer
        for iter_idx in range(count):
            s3_idx = s3_dev.event_count
            c3_idx = c3_dev.event_count
            # Forward: S3 -> C3
            s3_dev.send_command(f"TRANSFER 0 {transfer_bytes}")
            s3_dev.wait_for_event(
                lambda e: e.get("event") == "transfer_started" and e.get("session") == session,
                timeout=timeout,
                desc=f"transfer_started on S3 (iter {iter_idx})",
                start_index=s3_idx,
            )

            c3_dev.wait_for_event(
                lambda e: (
                    e.get("event") == "rx_assembled"
                    and e.get("session") == session
                    and e.get("service_id") == 2
                ),
                timeout=timeout,
                desc=f"rx_assembled on C3 (iter {iter_idx})",
                start_index=c3_idx,
            )
            s3_idx = s3_dev.event_count
            c3_idx = c3_dev.event_count
            # Reverse: C3 -> S3
            c3_dev.send_command(f"TRANSFER 0 {transfer_bytes}")
            c3_dev.wait_for_event(
                lambda e: e.get("event") == "transfer_started" and e.get("session") == session,
                timeout=timeout,
                desc=f"transfer_started on C3 (iter {iter_idx})",
                start_index=c3_idx,
            )
            s3_dev.wait_for_event(
                lambda e: (
                    e.get("event") == "rx_assembled"
                    and e.get("session") == session
                    and e.get("service_id") == 2
                ),
                timeout=timeout,
                desc=f"rx_assembled on S3 (iter {iter_idx})",
                start_index=s3_idx,
            )

        # Sample integrated target resources and RNG readiness after the
        # authenticated workload has exercised both devices.
        for device, side, target in (
            (s3_dev, "s3", "esp32s3"),
            (c3_dev, "c3", "esp32c3"),
        ):
            resource_start = device.event_count
            device.send_command("RESOURCES")
            resource_event = device.wait_for_event(
                lambda e: e.get("event") == "resources" and e.get("session") == session,
                timeout=timeout,
                desc=f"{side.upper()} integrated resource snapshot",
                start_index=resource_start,
            )
            validate_resources_event(resource_event, target, session)

            entropy_start = device.event_count
            device.send_command("ENTROPY_DIAGNOSTIC")
            entropy_event = device.wait_for_event(
                lambda e: e.get("event") == "entropy_diagnostic" and e.get("session") == session,
                timeout=timeout,
                desc=f"{side.upper()} entropy readiness diagnostic",
                start_index=entropy_start,
            )
            validate_entropy_diagnostic_event(entropy_event, session)

        tagged_events = (
            [("s3", ev) for ev in s3_dev.get_events()]
            + [("c3", ev) for ev in c3_dev.get_events()]
        )
        result = validate_dmp_pair_events(
            tagged_events,
            transfer_bytes,
            session,
            count=count,
            bidirectional=True,
            require_nvs_check=run_nvs_check,
        )
        result["evidence_dir"] = str(ev_dir)

        evidence_file = ev_dir / "evidence.json"
        evidence_file.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    finally:
        if s3_dev is not None:
            s3_dev.close()
        if c3_dev is not None:
            c3_dev.close()
        cmd_log.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Authenticated DMP ESP-NOW Pair Runner")
    parser.add_argument("--s3-port", required=True, help="Serial port for ESP32-S3")
    parser.add_argument("--c3-port", required=True, help="Serial port for ESP32-C3")
    parser.add_argument("--count", type=int, default=1, help="Bidirectional transfer count")
    parser.add_argument("--transfer-bytes", type=int, default=DEFAULT_TRANSFER_BYTES, help="Payload bytes")
    parser.add_argument("--evidence-dir", type=Path, default=None, help="Evidence directory")
    parser.add_argument("--timeout", type=float, default=25.0, help="Operation timeout in seconds")
    parser.add_argument(
        "--skip-nvs-check-for-epoch-transition",
        action="store_true",
        help="Keep the live owner at the newest durable epoch for a following transition probe",
    )
    args = parser.parse_args()

    result = run_dmp_pair(
        s3_port=args.s3_port,
        c3_port=args.c3_port,
        count=args.count,
        transfer_bytes=args.transfer_bytes,
        evidence_dir=args.evidence_dir,
        timeout=args.timeout,
        run_nvs_check=not args.skip_nvs_check_for_epoch_transition,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
