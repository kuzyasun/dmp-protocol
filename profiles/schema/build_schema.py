"""Regenerate the portable JSON Schema. No third-party packages required."""
import json
from pathlib import Path


def integer(low=1, high=2147483647):
    return {"type": "integer", "minimum": low, "maximum": high}


def enum(*values):
    return {"enum": list(values)}


def obj(**fields):
    return {"type": "object", "additionalProperties": False,
            "required": list(fields), "properties": fields}


def array(item, low=1, high=64):
    return {"type": "array", "minItems": low, "maxItems": high, "items": item}


U32 = integer(0, 4294967295)
POS = integer()
TEXT = {"type": "string", "minLength": 1, "maxLength": 96,
        "pattern": "^[A-Za-z0-9_.:/+-]+$"}
BOOL = {"type": "boolean"}
COMPONENTS = ("provider_retained", "provider_scratch", "association", "bootstrap",
              "sender", "assembly", "assembly_tombstone", "assembly_completion", "result", "history", "correlation", "control",
              "application_queue", "adapter", "stacks", "relay_cache", "freshness_tokens",
              "endpoint_metadata", "peer_state", "identity_context", "stream_decoder",
              "admission_owner")

SCHEMA = obj(
    contract=enum("DMP-test-manifest/1.2"),
    revisions=obj(core=enum(12), security=enum(6), bootstrap=enum(2),
                  recovery=enum(2), application=enum(4)),
    profile=obj(owner=enum("DMP-reference", "DMP-test"),
                id=enum("DIRECT-1", "RADIO-1", "TEST-RADIO-RETRY-ALL",
                        "TEST-DIRECT-ASYNC", "TEST-RADIO-N2",
                        "TEST-DIRECT-MINIMAL-128", "TEST-DIRECT-MINIMAL-256",
                        "TEST-DIRECT-SAMPLE-RETRY-2", "PEER-TCP-STREAM-R",
                        "MIXED-TCP-STREAM-R-SIM-PACKET", "TEST-DIRECT-MULTIPEER",
                        "TEST-DIRECT-DATA-BOTH-NONE", "TEST-DIRECT-DATA-BOTH-NNPSK0"),
                revision=integer(1, 6)),
    identity=obj(namespace=U32, nodes=array(U32, 2, 65535), default_service=enum(1),
                 epoch_source=enum("sec1-association", "random-u64-none"), restart=enum("fresh-handshake", "explicit-context-rebind"),
                 sample_epoch=enum("persistent-never-reused-u64"), sample_producer=U32),
    binding=obj(id=enum("DMP-test/SIM-STREAM-R", "DMP-test/SIM-PACKET",
                        "DMP-test/TCP-STREAM-R"), revision=enum(1),
                kind=enum("stream-r", "packet"), segmentation=enum("none"),
                route_change=enum("fail-active-transfer"), topology=enum("point-to-point", "static-unicast",
                                                                          "shared-endpoint-multi-peer"),
                context=enum("association", "origin-explicit"), ttl=integer(0, 4),
                forward_mtu=integer(32, 65535), return_mtu=integer(32, 65535),
                encoded_mtu=integer(32, 66000), frame_tx_ms=POS,
                tx_ownership=enum("copy", "borrow"), completion=enum("exactly-once-generation-tagged"),
                synchronous_completion=BOOL, cancellation=enum("terminal-event-releases-buffer"),
                disconnect=enum("settle-all-submissions-fail-transfers"),
                access=enum("reserved-half-duplex-slots"), return_opportunity=enum(True),
                burst_gate=enum("serialize-pair-services-directions-and-bootstrap"),
                return_slot_period_ms=POS, return_slot_width_ms=POS,
                bootstrap_integrity=enum("CRC32C")),
    services=array(obj(
        id=integer(1, 4294967295), reply_service=integer(1, 4294967295),
        service_encoding=enum("omitted", "explicit"),
        schema=enum("DMP-reference/SAMPLE-1/4", "DMP-test/OPAQUE-1/1"),
        payload_desc=enum("omitted"), recovery=enum("retry-all", "selective-32"),
        security=enum("NONE", "SEC-1"), freshness=BOOL, idempotent=enum(True),
        request_bytes=integer(1, 4096), result_bytes=integer(1, 4096), processing_ms=POS,
        data=obj(modes=array(enum("best-effort", "acknowledged"), 0, 2),
                 max_bytes=integer(0, 4096), best_effort_fragmentation=BOOL),
        acl=array(obj(node=U32, actions=array(enum("req", "data", "read", "status", "result"), 1, 5)), 2, 65535)), 2, 2),
    limits=obj(message_bytes=integer(17, 4096), fragments=integer(2, 32), chunk_bytes=integer(1, 1023),
               bootstrap_chunk_bytes=integer(1, 119), bootstrap_fragments=integer(2, 120),
               peers=integer(1, 4294967295), assemblies_per_peer=integer(1, 64),
               assembly_tombstones_per_peer=integer(1, 64), operations_per_service=integer(1, 64),
               sender_slots=integer(1, 64),
               control_slots=integer(2, 64), application_queue_slots=POS, adapter_slots=POS,
               data_local_attempts=POS, data_completions_per_peer=integer(0, 64)),
    security=obj(mode=enum("SEC-1"), noise_mode=enum("NNpsk0", "XX"), cipher=enum(1),
                 credential=enum("provisioned-pairwise-psk", "authenticated-oob-xx"),
                 trust_change=enum("owner-authorized-atomic-pin-and-acl"),
                 pending_per_pair=integer(1, 4), active_per_pair=integer(1, 4),
                 draining_per_pair=integer(0, 4), crypto_slots=integer(1, 4),
                 full_capacity=enum("reject-new-until-capacity"),
                 peer_restart=enum("retain-live-until-explicit-retirement"),
                 failed_aead_limit=integer(1, 65536), replay_window_bits=enum(64, 128, 256, 512, 1024),
                 encryption_limit=integer(1, 16777216), plaintext_limit=integer(1, 1073741824),
                 association_ms=POS, drain_ms=integer(0), pairing_timeout_ms=POS,
                 preauth_slots=POS, preauth_bytes=POS, attempt_ms=POS,
                 flight_attempts=integer(1, 32), flight_retry_ms=POS,
                 confirmation_attempts=integer(1, 32), confirmation_timeout_ms=POS,
                 duplicate_responses_per_attempt=integer(0, 64), response_window_ms=POS,
                 responses_per_window=POS, response_bytes_per_window=POS,
                 episode_attempts=POS, episode_ms=POS, episode_crypto_ms=POS,
                 crypto_per_attempt_ms=POS, episode_tx_bytes=POS, attempt_tx_bytes=POS,
                 restart_backoff_ms=POS, later_episodes_per_window=POS, later_window_ms=POS,
                 ingress_packets_per_window=POS, ingress_window_ms=POS, global_crypto_ms_per_window=POS),
    timing=obj(queue_ms=POS, forward_delay_ms=POS, return_delay_ms=POS,
               receipt_delay_ms=POS, burst_span_ms=POS, feedback_guard_ms=POS,
               feedback_delay_ms=POS, response_timeout_ms=POS,
               deadline_order=enum("available-terminal-or-feedback-first"),
               send_horizon_ms=POS, max_bursts=integer(1, 32), max_probes=integer(0, 31),
               max_status=integer(0, 32), burst_starts_ms=array(integer(0), 1, 32),
               jitter_ms=integer(0), record_margin_ms=POS, collect_ms=POS,
               assembly_ms=POS, inactivity_ms=enum(0), dedup_ms=POS, rejection_ms=POS,
               result_cache_ms=POS, result_deadline_ms=POS, correlation_ms=POS,
               tombstone_ms=POS, late_result_ms=POS, max_transfer_airtime_ms=POS,
               receipt_limit=POS, feedback_buffers=POS, data_local_lifetime_ms=POS,
               data_completion_ms=integer(0), data_settle_ms=POS,
               receipt_repeat_gap_ms=integer(0)),
    freshness=obj(lease_ms=integer(0, 60000), grant_delivery_age_ms=integer(0),
                  grant_nodes=array(U32, 0, 2), grant_acl=enum("same-authorized-service-only"),
                  tokens_per_association=integer(0, 64), tokens_per_principal=integer(0, 256),
                  grant_requests_per_pair=integer(0, 64), token_record_ms=integer(0),
                  grant_result_ms=integer(0)),
    sample=obj(init_attempts=POS, init_retry_ms=POS, init_deadline_ms=POS,
               synchronization=enum("correlated-read-current-generation"),
               no_sample_status=enum(64), data_bytes=enum(16), read_request_bytes=enum(1),
               read_result_bytes=enum(17), status_request_bytes=enum(1), status_result_bytes=enum(2)),
    relays=array(obj(node=U32, public_pn_filter=enum("reject-ge-2pow24", "forward-structurally-valid"),
                     cooldown_anchor=enum("last-forward-completion"),
                     cooldown_ms=POS, expiry_ms=POS, max_forwards_per_key=POS,
                     frame_tx_ms=POS, per_origin_airtime_ms=POS, global_airtime_ms=POS,
                     lower_duplicates=integer(0, 16), duplicate_tail_ms=integer(0),
                     forward_arrival_min_ms=integer(0), forward_arrival_max_ms=POS,
                     return_arrival_min_ms=integer(0), return_arrival_max_ms=POS), 0, 4),
    resources=array(obj(role=enum("endpoint", "relay"), target=TEXT,
                        flash_limit_bytes=POS, flash_reserved_bytes=POS,
                        regions=array(obj(id=TEXT, limit_bytes=POS), 1, 8),
                        charges=array(obj(component=enum(*COMPONENTS), region=TEXT,
                                          count=integer(0), bytes_each=integer(0)), 1, 128)), 1, 2),
)
SCHEMA = {"$schema": "https://json-schema.org/draft/2020-12/schema",
          "$id": "urn:dmp:test-manifest:1.2", **SCHEMA}
SEC1_SECURITY = SCHEMA["properties"]["security"]
SCHEMA["properties"]["security"] = {"oneOf": [
    obj(mode=enum("NONE")), SEC1_SECURITY]}
SCHEMA["properties"]["binding"]["required"].remove("bootstrap_integrity")
SCHEMA["properties"]["binding"]["properties"]["bootstrap_integrity"] = enum("CRC32C")
SCHEMA["properties"]["limits"]["required"].remove("bootstrap_chunk_bytes")
SCHEMA["properties"]["limits"]["required"].remove("bootstrap_fragments")
SCHEMA["properties"]["tcp_binding"] = obj(
    id=enum("DMP-test/TCP-STREAM-R"), revision=enum(1),
    placement=enum("peer-pair", "endpoint-to-relay"),
    listener_node=U32, connector_node=U32,
    bind_address=enum("127.0.0.1"), port_assignment=enum("ephemeral"),
    forward_mtu=integer(32, 65535), return_mtu=integer(32, 65535),
    encoded_mtu=integer(32, 66000),
    deadline_capability=enum("strict_latest_start"),
    tx_ownership=enum("copy"),
    start_boundary=enum("first-positive-nonblocking-write"),
    initial_sync=enum("receiver-ready-empty-delimiter"),
    receive_reset=enum("discard-through-next-delimiter"),
    partial_candidate_timeout_ms=POS,
    completion=enum("local-socket-handoff-not-peer-receipt"),
    cancellation=enum("cancel-before-start-close-after-start"),
    disconnect=enum("settle-exactly-once-possibly-transmitted-after-start"),
    reconnect=enum("new-generation-drop-partial-require-fresh-sec1"),
)
SCHEMA["properties"]["mixed_path"] = obj(
    id=enum("DMP-test/MIXED-TCP-STREAM-R-SIM-PACKET"), revision=enum(1),
    stream_endpoint=U32, bridge_node=U32, packet_endpoint=U32,
    forward_relays=array(U32, 2, 2), return_relays=array(U32, 2, 2),
    namespace_mapping=enum("identity"),
    context_policy=enum("origin-supplied-require-exact"),
    protected_policy=enum("preserve-all-core-bytes-except-route-ttl"),
    shared_state=enum("namespace-duplicate-cooldown-count-airtime"),
    recovery=enum("selective-32"),
)
SCHEMA["properties"]["multi_peer"] = obj(
    endpoint_node=U32,
    peer_nodes=array(U32, 4, 4),
    peer_isolation=enum("peer-handle-and-bound-association-generation"),
    response_routing=enum("reply-via-origin-peer-handle"),
    transport_lifetime=enum("pinned-until-each-peers-terminal-callbacks-settle"),
    per_peer=obj(pending_attempts=enum(1), active_associations=enum(1),
                 draining_associations=enum(1)),
    shared_endpoint=obj(pending_attempts=enum(4), active_associations=enum(4),
                        draining_associations=enum(4), sender_slots=enum(4),
                        services=enum(2), application_operations=enum(4)),
    sensitivity_rows=array(obj(
        name=enum("four_serial", "four_parallel"), peers=enum(4), services=enum(2),
        active_associations=enum(4), draining_associations=enum(4),
        pending_attempts=enum(4), crypto_slots=enum(1, 2),
        application_operations=enum(4), mtu_bytes=enum(256),
        max_message_bytes=enum(4096), return_period_ms=enum(1000),
        return_window_ms=enum(250)), 2, 2),
)
if __name__ == "__main__":
    Path(__file__).with_name("manifest-v1.schema.json").write_text(
        json.dumps(SCHEMA, indent=2) + "\n", encoding="utf-8", newline="\n")
