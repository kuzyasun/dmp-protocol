#!/usr/bin/env python3
"""Offline DMP test-manifest gate. See docs/DMP_Test_Manifest_Contract.md.

No endpoint or protocol state machine lives here. Runtime startup must enforce
the same published contract using the shared corpus, not trust this tool's exit.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

MAX_BYTES = 262144
MAX_DEPTH = 24
SCHEMA_DIR = Path(__file__).resolve().parents[1] / "profiles/schema"
SCHEMA_PATH = SCHEMA_DIR / "manifest-v1.schema.json"
TCP_PROFILES = {"PEER-TCP-STREAM-R", "MIXED-TCP-STREAM-R-SIM-PACKET"}
MULTI_PEER_PROFILE = "TEST-DIRECT-MULTIPEER"
DATA_BOTH_PROFILES = {"TEST-DIRECT-DATA-BOTH-NONE", "TEST-DIRECT-DATA-BOTH-NNPSK0"}
DATA_MODES = ("best-effort", "acknowledged")
DATA_COMPLETION_ROW_BYTES = 384  # Host design reserve for one completion and its immutable header.


class ProfileError(ValueError):
    def __init__(self, code, path, message):
        super().__init__(message)
        self.code, self.path, self.message = code, path, message


def require(condition, code, path, message):
    if not condition:
        raise ProfileError(code, path, message)


def _pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "json", "$", "duplicate member: " + key)
        result[key] = value
    return result


def _integer(value):
    require(len(value.lstrip("-")) <= 20, "json", "$", "integer exceeds 20 digits")
    return int(value)


def _noninteger(_value):
    raise ProfileError("json", "$", "only JSON integer numbers are allowed")


def _check_text(text):
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            require(depth <= MAX_DEPTH, "json", "$", "nesting exceeds 24 containers")
        elif char in "]}":
            depth -= 1


def _check_surrogates(value):
    if isinstance(value, str):
        require(not any(0xD800 <= ord(c) <= 0xDFFF for c in value),
                "encoding", "$", "unpaired Unicode surrogate")
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_surrogates(key)
            _check_surrogates(item)
    elif isinstance(value, list):
        for item in value:
            _check_surrogates(item)


def _schema(value, spec, path="$"):
    """Evaluate exactly the keyword subset used by our checked-in schema.

    Unknown schema keywords are a developer error, never silently ignored. The
    exported schema is standard JSON Schema, independently consumable by peers.
    """
    supported = {"$schema", "$id", "type", "enum", "minimum", "maximum",
                 "minLength", "maxLength", "pattern", "additionalProperties",
                 "required", "properties", "minItems", "maxItems", "items", "oneOf",
                 "uniqueItems"}
    if "oneOf" in spec:
        if isinstance(value, dict) and "mode" in value:
            selected = [alternative for alternative in spec["oneOf"]
                        if value["mode"] in alternative.get("properties", {}).get("mode", {}).get("enum", [])]
            if len(selected) == 1:
                _schema(value, selected[0], path)
                return
            if not selected:
                raise ProfileError("schema", path + ".mode", "not a permitted mode")
        matches = 0
        for alternative in spec["oneOf"]:
            try:
                _schema(value, alternative, path)
                matches += 1
            except ProfileError:
                pass
        require(matches == 1, "schema", path, "value must match exactly one permitted shape")
        return
    if set(spec) - supported:
        raise RuntimeError("unsupported schema keyword")
    if "enum" in spec:
        require(any(type(value) is type(candidate) and value == candidate
                    for candidate in spec["enum"]), "schema", path, "not a permitted value")
    kind = spec.get("type")
    if kind:
        types = {"object": dict, "array": list, "integer": int, "string": str, "boolean": bool}
        require(type(value) is types[kind], "schema", path, "expected " + kind)
    if kind == "object":
        require(spec.get("additionalProperties") is False, "schema", path, "schema is not closed")
        missing = set(spec["required"]) - set(value)
        unknown = set(value) - set(spec["properties"])
        require(not missing, "schema", path, "missing fields: " + ",".join(sorted(missing)))
        require(not unknown, "schema", path, "unknown fields: " + ",".join(sorted(unknown)))
        for key, item in value.items():
            _schema(item, spec["properties"][key], path + "." + key)
    elif kind == "array":
        require(spec["minItems"] <= len(value) <= spec["maxItems"], "schema", path, "array size outside bounds")
        if spec.get("uniqueItems", False):
            for index, item in enumerate(value):
                require(not any(type(item) is type(previous) and item == previous
                                for previous in value[:index]),
                        "schema", path, "array items must be unique")
        for index, item in enumerate(value):
            _schema(item, spec["items"], f"{path}[{index}]")
    elif kind == "integer":
        require(spec["minimum"] <= value <= spec["maximum"], "schema", path, "integer outside bounds")
    elif kind == "string":
        require(spec["minLength"] <= len(value) <= spec["maxLength"], "schema", path, "string length outside bounds")
        require(re.fullmatch(spec["pattern"], value) is not None, "schema", path, "invalid identifier")


def width(value):
    return max(1, (value.bit_length() + 6) // 7)


def origin_route_of(document):
    """Map binding topology/context onto dmp_config.origin_route.

    point-to-point + association is DIRECT-1 (no ROUTE). static-unicast +
    origin-explicit is TO_NODE. Callers already rejected other combinations.
    """
    binding = document["binding"]
    topology = binding["topology"]
    context = binding["context"]
    if topology == "point-to-point" and context == "association":
        return 0
    if topology == "static-unicast" and context == "origin-explicit":
        return 1
    raise ProfileError("profile", "$.binding", "route mapping is not defined for this binding")


def origin_ttl_of(document):
    """Map binding.ttl onto dmp_config.origin_ttl. DIRECT-1 stays 0."""
    if origin_route_of(document) == 0:
        return 0
    return int(document["binding"]["ttl"])


def _identity_and_services(m):
    p, b, ident, services = m["profile"], m["binding"], m["identity"], m["services"]
    none = m["security"]["mode"] == "NONE"
    direct = p["id"] in {"DIRECT-1", "TEST-DIRECT-ASYNC", "TEST-DIRECT-MINIMAL-128",
                          "TEST-DIRECT-MINIMAL-256", "TEST-DIRECT-SAMPLE-RETRY-2",
                          "TEST-DIRECT-MULTIPEER",
                          "PEER-TCP-STREAM-R"} | DATA_BOTH_PROFILES
    selective = p["id"] in {"RADIO-1", "TEST-RADIO-N2",
                             "MIXED-TCP-STREAM-R-SIM-PACKET"}
    retry_all_test = p["id"] == "TEST-RADIO-RETRY-ALL"
    test_families = {"TEST-RADIO-RETRY-ALL", "TEST-RADIO-N2", "TEST-DIRECT-ASYNC",
                     "TEST-DIRECT-MINIMAL-128", "TEST-DIRECT-MINIMAL-256",
                     "TEST-DIRECT-SAMPLE-RETRY-2", "TEST-DIRECT-MULTIPEER", "PEER-TCP-STREAM-R",
                     "MIXED-TCP-STREAM-R-SIM-PACKET"} | DATA_BOTH_PROFILES
    test = p["id"] in test_families
    require((p["id"] in {"DIRECT-1", "RADIO-1"} or test) and
            p["owner"] == ("DMP-test" if test else "DMP-reference") and
            p["revision"] == (1 if test else 6), "profile", "$.profile", "family owner/revision mismatch")
    if p["id"] in DATA_BOTH_PROFILES:
        expected_security = {"mode": "NONE"} if p["id"].endswith("-NONE") else {"mode": "SEC-1", "noise_mode": "NNpsk0"}
        require(all(m["security"].get(key) == value for key, value in expected_security.items()),
                "security", "$.security", "selected DATA test family requires its declared security mode")
        l = m["limits"]
        require((b["forward_mtu"], b["return_mtu"], b["encoded_mtu"],
                 b["return_slot_period_ms"], l["message_bytes"], l["chunk_bytes"],
                 l["fragments"], l["peers"], l["assemblies_per_peer"]) ==
                (256, 256, 263, 64, 1024, 64, 16, 1, 1),
                "profile", "$.binding", "selected DATA test family requires its declared direct geometry")
    require((ident["epoch_source"], ident["restart"]) ==
            (("random-u64-none", "explicit-context-rebind") if none else
             ("sec1-association", "fresh-handshake")),
            "identity", "$.identity", "epoch source/restart policy does not match endpoint security mode")
    require(("bootstrap_integrity" in b) == (not none), "security", "$.binding.bootstrap_integrity",
            "SEC-1 bootstrap reservations apply only to SEC-1")
    if p["id"] == "TEST-DIRECT-MULTIPEER":
        expected = ("DMP-test/SIM-STREAM-R", "stream-r", "shared-endpoint-multi-peer", "association")
    elif p["id"] == "PEER-TCP-STREAM-R":
        expected = ("DMP-test/TCP-STREAM-R", "stream-r", "point-to-point", "association")
    elif p["id"] == "MIXED-TCP-STREAM-R-SIM-PACKET":
        expected = ("DMP-test/SIM-PACKET", "packet", "static-unicast", "origin-explicit")
    else:
        expected = (("DMP-test/SIM-STREAM-R", "stream-r", "point-to-point", "association") if direct else
                    ("DMP-test/SIM-PACKET", "packet", "static-unicast", "origin-explicit"))
    require(tuple(b[k] for k in ("id", "kind", "topology", "context")) == expected,
            "profile", "$.binding", "binding is incompatible with selected family")
    require((not direct or (not m["relays"] and b["ttl"] == 0)) and b["ttl"] >= len(m["relays"]),
            "profile", "$.binding.ttl", "route/TTL does not cover the selected path")
    nodes = ident["nodes"]
    expected_node_count = 5 if p["id"] == "TEST-DIRECT-MULTIPEER" else None
    if p["id"] in DATA_BOTH_PROFILES:
        expected_node_count = 2
    node_count_valid = (len(nodes) == expected_node_count if expected_node_count is not None else
                        (len(nodes) >= 2 if none else len(nodes) == 2))
    require(node_count_valid and len(set(nodes)) == len(nodes),
            "identity", "$.identity.nodes", "selected profile has an invalid endpoint count or duplicate IDs")
    all_nodes = nodes + [relay["node"] for relay in m["relays"]]
    require(len(set(all_nodes)) == len(all_nodes) and ident["sample_producer"] in nodes,
            "identity", "$.identity", "node identities must be unique and producer must be an endpoint")
    message_ceiling = 4096 if p["id"] == "TEST-DIRECT-MULTIPEER" else 1024
    require(m["limits"]["message_bytes"] <= message_ceiling,
            "geometry", "$.limits.message_bytes", "selected profile exceeds its logical message ceiling")
    require({s["id"] for s in services} == {1, 2}, "service", "$.services", "require services 1 and 2 exactly once")
    for index, service in enumerate(services):
        path = f"$.services[{index}]"
        sid = service["id"]
        require(service["reply_service"] == sid and service["service_encoding"] ==
                ("omitted" if sid == ident["default_service"] else "explicit"),
                "service", path, "noncanonical default or asymmetric reply service")
        require(service["recovery"] == ("selective-32" if selective else "retry-all"),
                "profile", path + ".recovery", "recovery cannot change within the selected profile")
        require(service["schema"] == ("DMP-reference/SAMPLE-1/4" if sid == 1 else "DMP-test/OPAQUE-1/1"),
                "service", path, "service/schema mismatch")
        require(service["security"] == ("NONE" if none else "SEC-1"), "security",
                path + ".security", "service security must match the endpoint mode")
        acl_nodes = [acl["node"] for acl in service["acl"]]
        require(len(acl_nodes) == len(nodes) and len(set(acl_nodes)) == len(acl_nodes)
                and set(acl_nodes) == set(nodes),
                "service", path + ".acl", "ACL must cover every endpoint exactly once")
        for acl in service["acl"]:
            expected_actions = {"req", "data", "result"}
            if sid == 1:
                expected_actions = {"data", "result"} if acl["node"] == ident["sample_producer"] else {"read", "status"}
            require(set(acl["actions"]) == expected_actions and len(acl["actions"]) == len(expected_actions),
                    "service", path + ".acl", "unsupported or duplicate ACL action")
        require(max(service["request_bytes"], service["result_bytes"]) <= m["limits"]["message_bytes"],
                "service", path, "service payload exceeds logical message capacity")
        if sid == 1:
            require(service["request_bytes"] == 1 and service["result_bytes"] == 17 and not service["freshness"],
                    "service", path, "SAMPLE-1 contract cannot be changed")
        _data_policy(m, service, path + ".data")
    if retry_all_test:
        require(all(service["recovery"] == "retry-all" for service in services),
                "profile", "$.services", "retry-all test family must retain retry-all semantics")
    if p["id"] in {"TEST-DIRECT-ASYNC", "PEER-TCP-STREAM-R"}:
        require(not b["synchronous_completion"], "profile", "$.binding.synchronous_completion",
                "async test family requires delayed completion")
    elif p["id"] != "TEST-RADIO-N2":
        require(b["synchronous_completion"], "profile", "$.binding.synchronous_completion",
                "delayed completion is only allowed in an explicit async test family")
    if p["id"] == "TEST-RADIO-N2":
        require(selective and b["forward_mtu"] == 119 and b["return_mtu"] == 119 and
                b["encoded_mtu"] == 119 and len(m["relays"]) == 2,
                "profile", "$.binding", "N=2 test family requires its exact-fit 119-byte RADIO-1 path")
    if p["id"] in {"TEST-DIRECT-MINIMAL-128", "TEST-DIRECT-MINIMAL-256"}:
        ceiling = 128 if p["id"].endswith("128") else 256
        require(direct and not m["relays"] and m["freshness"]["lease_ms"] == 0 and
                m["limits"]["peers"] == 1 and m["limits"]["operations_per_service"] == 1 and
                m["limits"]["sender_slots"] == 4 and m["limits"]["application_queue_slots"] == 1 and
                m["limits"]["message_bytes"] == ceiling and
                services[1]["request_bytes"] == ceiling and services[1]["result_bytes"] == ceiling and
                m["limits"]["chunk_bytes"] == 64 and
                m["limits"]["fragments"] == (ceiling + 63) // 64 and
                m["security"]["draining_per_pair"] == 0 and m["security"]["drain_ms"] == 0,
                "profile", "$.limits", "minimal direct profile violates its bounded envelope or contract slot minima")
    return direct, selective


def _data_policy(m, service, path):
    policy = service["data"]
    modes = policy["modes"]
    cap = policy["max_bytes"]
    fragmentation = policy["best_effort_fragmentation"]
    require(modes == [mode for mode in DATA_MODES if mode in modes],
            "service", path + ".modes", "DATA modes must be ordered and unique")
    require((modes or cap == 0) and cap <= m["limits"]["message_bytes"],
            "service", path + ".max_bytes", "DATA cap exceeds the admitted payload policy")
    require(not fragmentation or "best-effort" in modes, "service",
            path + ".best_effort_fragmentation", "best-effort fragmentation requires best effort")
    require(not service["freshness"] or not modes or modes == ["acknowledged"], "service",
            path + ".modes", "S7-required DATA must be acknowledged")
    if service["id"] == 1:
        require(modes == ["best-effort"] and cap == m["sample"]["data_bytes"] and not fragmentation,
                "service", path, "SAMPLE-1 requires exactly one best-effort DATA frame")
    elif m["profile"]["id"] in DATA_BOTH_PROFILES:
        require(modes == list(DATA_MODES) and cap == service["request_bytes"] == 1024 and
                fragmentation and not service["freshness"],
                "profile", path, "positive DATA test family requires both modes and both geometries")
    else:
        require(modes == ["acknowledged"] and cap == service["request_bytes"] and not fragmentation,
                "profile", path, "selected family permits only acknowledged opaque DATA at the request cap")


def _tcp_bindings(m):
    """Validate TCP binding semantics for the corresponding profile family."""
    profile, binding = m["profile"], m["binding"]
    if profile["id"] not in TCP_PROFILES:
        require("tcp_binding" not in m and "mixed_path" not in m,
                "schema", "$.profile", "non-TCP profile cannot contain TCP binding fields")
        return

    require("tcp_binding" in m, "profile", "$.tcp_binding",
            "TCP Stream R profiles require their transport binding settings")
    tcp = m["tcp_binding"]
    nodes = m["identity"]["nodes"]
    stream_cap = max(tcp["forward_mtu"], tcp["return_mtu"])
    n = stream_cap + 4
    stream_encoded = n + n // 254 + 2
    require(tcp["encoded_mtu"] >= stream_encoded, "mtu", "$.tcp_binding.encoded_mtu",
            "TCP Stream R envelope exceeds encoded capacity")
    require(tcp["partial_candidate_timeout_ms"] ==
            binding["frame_tx_ms"] + max(m["timing"]["forward_delay_ms"],
                                          m["timing"]["return_delay_ms"]) +
            m["timing"]["record_margin_ms"],
            "timing", "$.tcp_binding.partial_candidate_timeout_ms",
            "absolute Stream R candidate timeout must equal the derived bound")

    if profile["id"] == "PEER-TCP-STREAM-R":
        require(not m["relays"] and
                "mixed_path" not in m, "profile", "$.profile",
                "direct TCP profile cannot include relays or mixed-path fields")
        require(tcp["placement"] == "peer-pair" and
                (tcp["connector_node"], tcp["listener_node"]) == (nodes[0], nodes[1]),
                "profile", "$.tcp_binding", "direct TCP connector/listener roles must follow peer order")
        require(binding["id"] == "DMP-test/TCP-STREAM-R" and
                binding["forward_mtu"] == tcp["forward_mtu"] == 256 and
                binding["return_mtu"] == tcp["return_mtu"] == 256 and
                binding["encoded_mtu"] == tcp["encoded_mtu"] == 263 and
                binding["tx_ownership"] == "copy" and not binding["synchronous_completion"],
                "profile", "$.binding", "direct TCP caps and ownership must match the frozen binding")
        return

    if profile["id"] == "MIXED-TCP-STREAM-R-SIM-PACKET":
        mixed = m.get("mixed_path")
        require(mixed is not None, "profile", "$.mixed_path", "mixed profile requires the mixed path declaration")
        relay_nodes = [relay["node"] for relay in m["relays"]]
        require(len(m["relays"]) == 2 and mixed["forward_relays"] == relay_nodes and
                mixed["return_relays"] == list(reversed(relay_nodes)),
                "route", "$.mixed_path", "mixed relay orders must match the packet path in both directions")
        require((mixed["stream_endpoint"], mixed["bridge_node"], mixed["packet_endpoint"]) ==
                (nodes[0], relay_nodes[0], nodes[1]) and
                (tcp["connector_node"], tcp["listener_node"]) ==
                (mixed["stream_endpoint"], mixed["bridge_node"]),
                "route", "$.mixed_path", "TCP endpoint, bridge, packet endpoint and relay order disagree")
        require(tcp["placement"] == "endpoint-to-relay" and
                binding["id"] == "DMP-test/SIM-PACKET" and
                binding["forward_mtu"] == binding["return_mtu"] == 256 and
                binding["encoded_mtu"] == 256 and
                tcp["forward_mtu"] == tcp["return_mtu"] == 256 and tcp["encoded_mtu"] == 263,
                "mtu", "$.mixed_path", "mixed path must retain the frozen TCP and SIM-PACKET capacities")
        require(all(service["recovery"] == "selective-32" for service in m["services"]),
                "profile", "$.services", "mixed profile fixes SELECTIVE-32 for both services")
        return

    require(False, "profile", "$.profile", "unknown TCP binding profile")


def _multi_peer_profile(m):
    """Validate one authenticated four-peer endpoint and both D1 sensitivity rows."""
    require("multi_peer" in m, "profile", "$.multi_peer",
            "multi-peer profile requires its shared-endpoint settings")
    ident, binding, limits = m["identity"], m["binding"], m["limits"]
    security, multi = m["security"], m["multi_peer"]
    endpoint = multi["endpoint_node"]
    peers = multi["peer_nodes"]
    require(m["profile"]["id"] == "TEST-DIRECT-MULTIPEER" and
            binding["topology"] == "shared-endpoint-multi-peer" and
            binding["kind"] == "stream-r" and binding["context"] == "association" and
            binding["forward_mtu"] == binding["return_mtu"] == 256 and
            binding["encoded_mtu"] == 263,
            "profile", "$.binding", "multi-peer fixture requires the 256-byte core / 263-byte Stream R profile")
    require(len(set(peers)) == 4 and endpoint not in peers and
            set(ident["nodes"]) == {endpoint, *peers} and len(ident["nodes"]) == 5 and
            ident["sample_producer"] == endpoint,
            "identity", "$.multi_peer", "endpoint plus four distinct peer identities must match identity.nodes; endpoint is the SAMPLE-1 producer")
    require(limits["peers"] == 4 and limits["operations_per_service"] == 1 and
            limits["sender_slots"] == 4 and limits["message_bytes"] == 4096 and
            limits["fragments"] == 32 and limits["chunk_bytes"] == 128 and
            m["services"][1]["request_bytes"] == m["services"][1]["result_bytes"] == 4096,
            "resources", "$.limits", "D1 endpoint limits must cover the four-peer 4096-byte sensitivity rows")
    per_peer = multi["per_peer"]
    shared = multi["shared_endpoint"]
    require(per_peer == {"pending_attempts": security["pending_per_pair"],
                         "active_associations": security["active_per_pair"],
                         "draining_associations": security["draining_per_pair"]} and
            shared["pending_attempts"] == limits["peers"] * per_peer["pending_attempts"] and
            shared["active_associations"] == limits["peers"] * per_peer["active_associations"] and
            shared["draining_associations"] == limits["peers"] * per_peer["draining_associations"] and
            shared["sender_slots"] == limits["sender_slots"] == 4 and
            shared["services"] == len(m["services"]) == 2 and
            shared["application_operations"] == 4,
            "resources", "$.multi_peer", "per-peer lifecycle quotas and endpoint-wide storage quotas disagree")
    require(security["pending_per_pair"] == security["active_per_pair"] ==
            security["draining_per_pair"] == 1 and security["crypto_slots"] == 2,
            "security", "$.security", "D1 admits one pending/active/draining association per peer and two endpoint crypto slots")
    require(binding["return_slot_period_ms"] == 1000 and
            binding["return_slot_width_ms"] == 250,
            "schedule", "$.binding", "D1 sensitivity rows require the 1000/250 ms return schedule")
    expected_rows = {
        "four_serial": {"peers": 4, "services": 2, "active_associations": 4,
                        "draining_associations": 4, "pending_attempts": 4,
                        "crypto_slots": 1, "application_operations": 4,
                        "mtu_bytes": 256, "max_message_bytes": 4096,
                        "return_period_ms": 1000, "return_window_ms": 250},
        "four_parallel": {"peers": 4, "services": 2, "active_associations": 4,
                           "draining_associations": 4, "pending_attempts": 4,
                           "crypto_slots": 2, "application_operations": 4,
                           "mtu_bytes": 256, "max_message_bytes": 4096,
                           "return_period_ms": 1000, "return_window_ms": 250},
    }
    actual_rows = {row["name"]: {key: value for key, value in row.items() if key != "name"}
                   for row in multi["sensitivity_rows"]}
    require(actual_rows == expected_rows,
            "resources", "$.multi_peer.sensitivity_rows", "four_serial/four_parallel must exactly match experiment_manifest.json")
    return True


def _security(m):
    s, t = m["security"], m["timing"]
    if s["mode"] == "NONE":
        require(set(s) == {"mode"}, "security", "$.security", "NONE cannot reserve or configure SEC-1 state")
        require(not any(service["freshness"] for service in m["services"]),
                "security", "$.services", "SEC-1 freshness is unavailable in NONE")
        return
    require(s["mode"] == "SEC-1" and s["credential"] == ("provisioned-pairwise-psk" if s["noise_mode"] == "NNpsk0" else "authenticated-oob-xx"),
            "security", "$.security.credential", "credential/mode mismatch")
    if m["profile"]["id"] == MULTI_PEER_PROFILE:
        pending = m["multi_peer"]["shared_endpoint"]["pending_attempts"]
        require(s["crypto_slots"] <= pending and
                s["pending_per_pair"] <= s["preauth_slots"],
                "security", "$.security", "endpoint crypto/pending or per-peer pending/preauth admission mismatch")
    else:
        require(s["crypto_slots"] <= s["pending_per_pair"] <= s["preauth_slots"],
                "security", "$.security", "crypto/pending/preauth admission mismatch")
    require(s["preauth_bytes"] >= 120 * s["preauth_slots"], "security", "$.security.preauth_bytes", "whole bootstrap flights must be reserved")
    require(s["drain_ms"] < s["association_ms"] and (s["draining_per_pair"] > 0 or s["drain_ms"] == 0),
            "security", "$.security.drain_ms", "draining exceeds association policy")
    require(s["association_ms"] >= t["correlation_ms"] + t["queue_ms"],
            "security", "$.security.association_ms", "association cannot cover admitted exchange")
    require(s["pairing_timeout_ms"] <= s["attempt_ms"] and s["crypto_per_attempt_ms"] <= s["attempt_ms"],
            "security", "$.security.attempt_ms", "attempt does not cover pairing/crypto budget")
    attempts = s["episode_attempts"]
    require(s["episode_ms"] >= attempts * s["attempt_ms"] + (attempts - 1) * s["restart_backoff_ms"],
            "security", "$.security.episode_ms", "episode does not cover attempts and backoff")
    require(s["episode_crypto_ms"] >= attempts * s["crypto_per_attempt_ms"] and
            s["episode_crypto_ms"] <= s["episode_ms"] * s["crypto_slots"],
            "security", "$.security.episode_crypto_ms", "episode crypto budget contradicts admitted work")
    require(s["episode_tx_bytes"] >= attempts * s["attempt_tx_bytes"],
            "security", "$.security.episode_tx_bytes", "episode traffic budget too small")
    require(s["later_window_ms"] >= s["episode_ms"] and
            s["global_crypto_ms_per_window"] >= s["later_episodes_per_window"] * s["episode_crypto_ms"] and
            s["global_crypto_ms_per_window"] <= s["later_window_ms"] * s["crypto_slots"],
            "security", "$.security", "later-episode global work window inconsistent")


def _frames(m, direct):
    l, b, ident = m["limits"], m["binding"], m["identity"]
    none = m["security"]["mode"] == "NONE"
    size, chunk = l["message_bytes"], l["chunk_bytes"]
    require(chunk < size, "geometry", "$.limits.chunk_bytes", "fragment chunk must be smaller than logical maximum")
    count = (size + chunk - 1) // chunk
    boot_chunk = l.get("bootstrap_chunk_bytes", 1)
    boot_count = 0 if none else (120 + boot_chunk - 1) // boot_chunk
    fragment_limit = 32 if not direct or m["profile"]["id"] == MULTI_PEER_PROFILE else 16
    require(count <= l["fragments"] <= fragment_limit, "geometry", "$.limits.fragments", "fragment geometry exceeds family capacity")
    if not none:
        require(boot_count <= l["bootstrap_fragments"], "geometry", "$.limits.bootstrap_fragments", "bootstrap requires its own sufficient fragment quota")
    node_width = max(width(n) for n in ident["nodes"])
    context = 2 + width(ident["namespace"]) + 8
    # ROUTE carries only the source and destination node IDs.  The profile's
    # full node inventory determines their maximum allowed widths, but the
    # unrelated peers are not serialized into each frame.
    route = 1 + 2 * node_width
    # SEC-1's PN/CID header is deliberately retained unchanged. NONE carries
    # the full logical key on the wire and has its own CRC32C descriptor.
    base = (9 + (0 if direct else route) if none else
            18 + (0 if direct else route + context))
    app_frames, app_headers, status_frames, ack_frames = [], [], [], []
    data_geometry = {}
    frag = width(count - 1) + width(chunk) + width(size)
    identity = context + (2 + node_width if direct else 0) if none else 0
    reply_to = 2 + width(ident["namespace"]) + node_width + 8 + 5 if none else 7
    trailer = 4 if none else 16
    for index, service in enumerate(m["services"]):
        service_ext = 0 if service["id"] == ident["default_service"] else 2 + width(service["id"])
        if none:
            # NONE application replies carry the complete REPLY_TO key; the
            # response STATUS reserve is checked as a separate frame below.
            header = base + identity + reply_to + service_ext + frag
        else:
            header = base + 7 + 7 + service_ext + (18 if service["freshness"] else 0) + frag
        app_headers.append(header)
        app_frames.append(header + chunk + trailer)
        status_frames.append(base + identity + 7 + service_ext + 4 + trailer)
        ack_frames.append(base + identity + reply_to + service_ext + trailer)
        data_header = base + identity + service_ext + (18 if service["freshness"] else 0)
        data_geometry[str(service["id"])] = _data_geometry(
            b, l, service["data"], data_header, trailer, f"$.services[{index}].data")
    # Service 0 grant/result requires REPLY_TO + explicit SERVICE_ID + 21 bytes.
    none_identity = context + (2 + node_width if direct else 0)
    control = base + (none_identity if none else 0) + 7 + 3 + 21 + (4 if none else 16)
    sample = base + (none_identity if none else 0) + 7 + 7 + 17 + (4 if none else 16)
    # VT, HDR_LEN, OPTIONS, SEQ=FLIGHT, INTEGRITY_DESC=CRC32C.
    boot_header = 0 if none else 5 + context + (2 + node_width if direct else route)
    if not none:
        boot_header += width(boot_count - 1) + width(boot_chunk) + width(120)
    boot_frame = 0 if none else boot_header + boot_chunk + 4
    frame = max(*app_frames, *status_frames, *ack_frames, control, sample, boot_frame)
    require(max(*app_headers, boot_header, base + 10) <= 255 and frame <= min(b["forward_mtu"], b["return_mtu"]),
            "mtu", "$.binding", "worst PN/header/index/application/bootstrap/control frame exceeds path MTU")
    core = max(b["forward_mtu"], b["return_mtu"])
    encoded = core + 4 + (core + 4) // 254 + 2 if direct else core
    require(encoded <= b["encoded_mtu"], "mtu", "$.binding.encoded_mtu", "binding encoding exceeds frame capacity")
    return {"fragment_count": count, "bootstrap_fragment_count": boot_count,
            "app_frame_bytes": max(app_frames), "status_frame_bytes": max(status_frames),
            "bootstrap_frame_bytes": boot_frame, "encoded_frame_bytes": encoded,
            "data_geometry": data_geometry}


def _data_geometry(binding, limits, policy, header, trailer, path):
    cap, chunk = policy["max_bytes"], limits["chunk_bytes"]
    best_effort = "best-effort" in policy["modes"]
    geometry = {}
    for direction in ("forward", "return"):
        mtu = binding[direction + "_mtu"]
        one_frame = mtu - header - trailer
        count = 0
        if policy["modes"]:
            require(one_frame >= 0, "mtu", path, "DATA header exceeds the path MTU")
            count = 1
            if cap > one_frame:
                require(not best_effort or policy["best_effort_fragmentation"], "mtu", path,
                        "one-frame best-effort DATA cap exceeds the path MTU")
                count = (cap + chunk - 1) // chunk
                require(2 <= count <= limits["fragments"], "geometry", path,
                        "DATA cap cannot be carried by the admitted chunk and fragment count")
                frag_header = header + width(count - 1) + width(chunk) + width(cap)
                require(frag_header <= 255 and frag_header + chunk + trailer <= mtu,
                        "mtu", path, "maximum DATA fragment exceeds the path MTU")
        geometry[direction + "_one_frame_bytes"] = max(0, one_frame)
        geometry[direction + "_fragment_count"] = count
    return geometry


def _timing(m, selective, derived):
    t, b = m["timing"], m["binding"]
    f, r, span, margin = (t[k] for k in ("forward_delay_ms", "return_delay_ms", "burst_span_ms", "record_margin_ms"))
    horizon, queue, delay = t["send_horizon_ms"], t["queue_ms"], max(f, r)
    floor = f + t["receipt_delay_ms"] + r
    if selective:
        floor = max(floor, 2*f + span + t["feedback_guard_ms"] + t["feedback_delay_ms"] + r,
                    2*r + span + t["feedback_guard_ms"] + t["feedback_delay_ms"] + f)
    require(t["response_timeout_ms"] >= floor, "timing", "$.timing.response_timeout_ms", "timeout is earlier than admitted feedback/receipt")
    bursts, starts = t["max_bursts"], t["burst_starts_ms"]
    require(len(starts) == bursts and starts[0] == 0, "schedule", "$.timing.burst_starts_ms", "one reservation per burst, beginning at zero")
    require(all(right >= left + span + t["response_timeout_ms"] + t["jitter_ms"] for left, right in zip(starts, starts[1:])),
            "schedule", "$.timing.burst_starts_ms", "source burst reservations overlap admitted wait/jitter")
    require(starts[-1] + span <= horizon, "schedule", "$.timing.send_horizon_ms", "final burst exceeds absolute horizon")
    require(t["max_probes"] <= bursts - 1 and
            ((t["max_probes"] >= 1 and t["max_status"] >= bursts) if selective else (t["max_probes"] == t["max_status"] == 0)),
            "schedule", "$.timing", "probe/status caps incompatible with recovery envelope")
    period, window = b["return_slot_period_ms"], b["return_slot_width_ms"]
    traversal = b["frame_tx_ms"] + delay
    require(window >= 2*traversal and period - window >= traversal and
            b["return_slot_period_ms"] + b["return_slot_width_ms"] <= min(t["receipt_delay_ms"], t["feedback_delay_ms"]),
            "schedule", "$.binding", "superframe must fit one complete data path and two reverse control paths")
    require(span >= max(derived["fragment_count"], derived["bootstrap_fragment_count"]) * period and
            all(start % period == 0 for start in starts) and queue >= period,
            "schedule", "$.timing", "serialized path reservations do not fit burst/queue/phase bounds")
    require(t["receipt_limit"] >= bursts and m["limits"]["control_slots"] >= t["feedback_buffers"] + 1,
            "schedule", "$.timing", "control reservation cannot cover receipts independently")
    # Reserve application and maximum bootstrap schedules together; no airtime
    # inference from payload bytes or optimistic selective masks.
    frames = bursts * (derived["fragment_count"] + derived["bootstrap_fragment_count"]) + t["max_status"] + t["receipt_limit"]
    require(t["max_transfer_airtime_ms"] >= frames * b["frame_tx_ms"],
            "schedule", "$.timing.max_transfer_airtime_ms", "transfer airtime reserve is insufficient")
    require(t["collect_ms"] >= horizon + delay and t["assembly_ms"] >= max(horizon + delay, t["collect_ms"]) + margin,
            "timing", "$.timing.assembly_ms", "absolute assembly lifetime cannot cover collection and margin")
    _data_timing(m, derived, delay)
    history = horizon + queue + f + r + margin
    for key in ("dedup_ms", "rejection_ms", "result_cache_ms", "tombstone_ms"):
        require(t[key] >= history, "timing", "$.timing." + key, "history expires inside the admitted retry/delay envelope")
    result = 2*(queue + horizon + delay) + max(x["processing_ms"] for x in m["services"]) + t["receipt_delay_ms"]
    require(t["result_deadline_ms"] >= result and t["correlation_ms"] >= t["result_deadline_ms"] + t["late_result_ms"] + margin and
            t["tombstone_ms"] >= t["correlation_ms"], "timing", "$.timing", "result/correlation/terminal tombstone lifetime insufficient")
    sample = m["sample"]
    require(sample["init_deadline_ms"] >= sample["init_attempts"]*t["result_deadline_ms"] + (sample["init_attempts"]-1)*sample["init_retry_ms"],
            "timing", "$.sample.init_deadline_ms", "sample initialization deadline cannot cover configured attempts")
    fresh = m["freshness"]
    need = fresh["grant_delivery_age_ms"] + queue + horizon + delay
    fresh_services = [service for service in m["services"] if service["freshness"]]
    if fresh_services:
        need += max(service["processing_ms"] for service in fresh_services)
        require(need < fresh["lease_ms"], "timing", "$.freshness", "freshness expires before final new-command admission")
        eligible_nodes = {
            acl["node"] for service in fresh_services for acl in service["acl"]
            if "req" in acl["actions"] or ("data" in acl["actions"] and
                                           "acknowledged" in service["data"]["modes"])
        }
        require(set(fresh["grant_nodes"]) == set(m["identity"]["nodes"]) and len(fresh["grant_nodes"]) == 2 and
                set(fresh["grant_nodes"]) <= eligible_nodes and
                0 < fresh["grant_requests_per_pair"] <= fresh["tokens_per_association"] <= fresh["tokens_per_principal"] and
                fresh["token_record_ms"] >= fresh["lease_ms"] and fresh["grant_result_ms"] >= history,
                "security", "$.freshness", "grant authorization, token admission or control-result retention missing")
    else:
        require(all(value == 0 for key, value in fresh.items() if key not in ("grant_nodes", "grant_acl")) and not fresh["grant_nodes"],
                "timing", "$.freshness", "unused freshness must be explicitly disabled")
    derived.update(response_floor_ms=floor, freshness_required_ms=need, transfer_frame_reserve=frames)


def _data_timing(m, derived, delay):
    t, b, limits = m["timing"], m["binding"], m["limits"]
    queue, margin = t["queue_ms"], t["record_margin_ms"]
    lifetime, completion = t["data_local_lifetime_ms"], t["data_completion_ms"]
    quota = limits["data_completions_per_peer"]
    require(lifetime == queue + t["burst_span_ms"], "timing", "$.timing.data_local_lifetime_ms",
            "test binding requires queue plus burst span for the local DATA lifetime")
    require(limits["data_local_attempts"] == 2, "schedule", "$.limits.data_local_attempts",
            "test binding reserves exactly two local attempts per slice")
    require(t["data_settle_ms"] == queue + b["frame_tx_ms"] + delay + margin,
            "timing", "$.timing.data_settle_ms", "adapter settlement must cover queue, transmission, delay and margin")
    repeat_gap = t["receipt_delay_ms"] if m["relays"] else 0
    require(t["receipt_repeat_gap_ms"] == repeat_gap, "timing", "$.timing.receipt_repeat_gap_ms",
            "a relayed path uses receipt delay for the repeat gap and a relay-free path uses zero")
    minimum_entries, minimum_span = 0, 0
    if any(service["data"]["best_effort_fragmentation"] for service in m["services"]):
        require(t["collect_ms"] >= lifetime + delay, "timing", "$.timing.collect_ms",
                "collection cannot expire inside the best-effort send and delivery interval")
        require(completion >= lifetime + delay + margin, "timing", "$.timing.data_completion_ms",
                "best-effort completion fence expires before the final possible fragment and margin")
        # Each fragmented transfer needs at least two reserved source slots.
        # Active reservations share the completion subquota with successes.
        minimum_span = 2 * b["return_slot_period_ms"]
        minimum_entries = (completion + minimum_span - 1) // minimum_span + limits["assemblies_per_peer"]
        require(minimum_entries <= quota <= limits["assembly_tombstones_per_peer"],
                "resources", "$.limits.data_completions_per_peer",
                "completion subquota must cover the admitted rate and fit the shared fence capacity")
    else:
        require(completion == 0 and quota == 0, "timing", "$.timing.data_completion_ms",
                "a profile without best-effort fragmentation has no completion reservation")
    derived.update(data_completion_min_span_ms=minimum_span,
                   data_completion_min_entries=minimum_entries)


def _establishment(m, derived):
    s, b, t = m["security"], m["binding"], m["timing"]
    if s["mode"] == "NONE":
        derived.update(establishment_frame_reserve=0, establishment_wire_bytes=0,
                       establishment_ms=0, bootstrap_flight_span_ms=0)
        return
    period, delay = b["return_slot_period_ms"], max(t["forward_delay_ms"], t["return_delay_ms"])
    flight_span = derived["bootstrap_fragment_count"] * period
    retry_floor = 2*(flight_span + delay) + s["crypto_per_attempt_ms"] + s["pairing_timeout_ms"]
    require(s["flight_retry_ms"] >= retry_floor and s["flight_retry_ms"] % period == 0,
            "security", "$.security.flight_retry_ms", "cached-flight retry cannot cover serialized peer flight/verification")
    # XX must keep retransmitting cached flight 3 while waiting for READY.
    # Reserve one complete flight-3 copy even in the initial confirmation slot.
    xx_confirmation_flights = s["confirmation_attempts"] if s["noise_mode"] == "XX" else 0
    confirmation_floor = 2*(period + delay) + t["receipt_delay_ms"]
    if xx_confirmation_flights:
        confirmation_floor += flight_span + delay
    require(s["confirmation_timeout_ms"] >= confirmation_floor and s["confirmation_timeout_ms"] % period == 0,
            "security", "$.security.confirmation_timeout_ms", "confirmation retry cannot cover FINISH/READY path")
    flights = 2 if s["noise_mode"] == "NNpsk0" else 3
    responses = flights*s["flight_attempts"] + s["duplicate_responses_per_attempt"] + xx_confirmation_flights + 2*s["confirmation_attempts"]
    frames = (flights*s["flight_attempts"] + s["duplicate_responses_per_attempt"] + xx_confirmation_flights) * derived["bootstrap_fragment_count"] + 2*s["confirmation_attempts"]
    traffic = frames*derived["encoded_frame_bytes"]
    # All allowed duplicate responses consume their own serialized full-flight
    # reservation. Budgets include both origins, deliberately conservative.
    duration = (flights*s["flight_attempts"] + s["duplicate_responses_per_attempt"]) * s["flight_retry_ms"]
    duration += s["confirmation_attempts"]*s["confirmation_timeout_ms"] + s["pairing_timeout_ms"] + s["crypto_per_attempt_ms"]
    require(s["attempt_ms"] >= duration and s["attempt_tx_bytes"] >= traffic,
            "security", "$.security", "attempt deadline/wire traffic cannot cover bootstrap and confirmation schedule")
    require(s["response_window_ms"] <= s["attempt_ms"] and s["responses_per_window"] >= responses and
            s["response_bytes_per_window"] >= traffic,
            "security", "$.security", "duplicate-response rate/byte window cannot admit selected schedule")
    require(s["ingress_packets_per_window"] >= frames,
            "security", "$.security.ingress_packets_per_window", "ingress budget cannot admit a complete selected attempt")
    require(s["encryption_limit"] >= derived["transfer_frame_reserve"] + 2*s["confirmation_attempts"] and
            s["plaintext_limit"] >= derived["transfer_frame_reserve"]*m["limits"]["message_bytes"],
            "security", "$.security", "association encryption/plaintext limits cannot admit the transfer envelope")
    derived.update(establishment_frame_reserve=frames, establishment_wire_bytes=traffic,
                   establishment_ms=duration, bootstrap_flight_span_ms=flight_span)


def _relays(m, derived):
    t, relays = m["timing"], m["relays"]
    none = m["security"]["mode"] == "NONE"
    starts, span = t["burst_starts_ms"], t["burst_span_ms"]
    for direction, ordered in (("forward", relays), ("return", list(reversed(relays)))):
        preceding_end = 0
        for relay in ordered:
            path = f"$.relays[node={relay['node']}]"
            low, high = relay[direction + "_arrival_min_ms"], relay[direction + "_arrival_max_ms"]
            require(preceding_end <= low <= high, "relay", path, "inconsistent per-hop arrival intervals")
            copies = 1 + relay["lower_duplicates"]
            # Wait through the entire arrival/duplicate interval, then reserve
            # serial transmission of every admitted copy, not just one frame.
            preceding_end = high + relay["duplicate_tail_ms"] + copies*relay["frame_tx_ms"]
            require(preceding_end <= t[direction + "_delay_ms"], "relay", path, "relay schedule exceeds endpoint delivery bound")
            require(all(nxt + low >= prev + span + high + relay["duplicate_tail_ms"] + copies*relay["frame_tx_ms"] + relay["cooldown_ms"]
                        for prev, nxt in zip(starts, starts[1:])),
                    "relay", path, "arrival/duplicate tail can consume the next cooldown opportunity")
            boot_opportunities = 0 if none else m["security"]["flight_attempts"] + m["security"]["duplicate_responses_per_attempt"]
            confirmation_span = m["binding"]["return_slot_period_ms"]
            if not none and m["security"]["noise_mode"] == "XX":
                boot_opportunities += m["security"]["confirmation_attempts"]
                confirmation_span = derived["bootstrap_flight_span_ms"]
            require(relay["max_forwards_per_key"] >= max(t["max_bursts"], boot_opportunities,
                                                          0 if none else m["security"]["confirmation_attempts"]) * copies,
                    "relay", path, "duplicate forwarding can exhaust per-key count")
            require(relay["expiry_ms"] >= starts[-1] + span + high - low + relay["duplicate_tail_ms"] + copies*relay["frame_tx_ms"] + t["record_margin_ms"],
                    "relay", path, "relay record expires before the final reserved opportunity")
            require(t["receipt_repeat_gap_ms"] >= preceding_end - low + relay["cooldown_ms"],
                    "relay", path, "receipt repeats can arrive before the relay cooldown ends")
            require(relay["max_forwards_per_key"] >= t["receipt_limit"] * copies,
                    "relay", path, "duplicate forwarding can exhaust the repeated-ACK key count")
            ack_expiry = (t["queue_ms"] + t["send_horizon_ms"] +
                          max(t["forward_delay_ms"], t["return_delay_ms"]) +
                          t["receipt_delay_ms"] + preceding_end + t["record_margin_ms"])
            require(relay["expiry_ms"] >= ack_expiry, "relay", path,
                    "relay record expires before the final repeated-ACK opportunity")
            if not none:
                require(m["security"]["flight_retry_ms"] + low >= derived["bootstrap_flight_span_ms"] + high + relay["duplicate_tail_ms"] + copies*relay["frame_tx_ms"] + relay["cooldown_ms"] and
                        m["security"]["confirmation_timeout_ms"] + low >= confirmation_span + high + relay["duplicate_tail_ms"] + copies*relay["frame_tx_ms"] + relay["cooldown_ms"] and
                        relay["expiry_ms"] >= derived["establishment_ms"] + high - low + relay["duplicate_tail_ms"] + copies*relay["frame_tx_ms"] + t["record_margin_ms"],
                        "relay", path, "bootstrap duplicate/retry schedule exceeds relay cooldown or expiry")
            airtime = (2 * len(m["services"]) * derived["transfer_frame_reserve"] +
                       (0 if none else derived["establishment_frame_reserve"]*m["security"]["episode_attempts"]))*copies*relay["frame_tx_ms"]
            require(relay["per_origin_airtime_ms"] >= airtime and relay["global_airtime_ms"] >= 2*airtime,
                    "relay", path, "relay airtime does not cover both origins and admitted service concurrency")


def _resources(m, derived):
    s, l = m["security"], m["limits"]
    none = s["mode"] == "NONE"
    multi_peer = m["profile"]["id"] == MULTI_PEER_PROFILE
    roles = {r["role"] for r in m["resources"]}
    expected = {"endpoint", "relay"} if m["relays"] else {"endpoint"}
    require(roles == expected and len(roles) == len(m["resources"]), "resources", "$.resources", "resource roles missing or duplicated")
    peers = l["peers"]
    if none and m["profile"]["id"] != MULTI_PEER_PROFILE:
        require(peers == len(m["identity"]["nodes"]) - 1,
                "resources", "$.limits.peers", "NONE peer quota must match the configured remote identities")
    associations = 0 if none else peers * (s["pending_per_pair"] + s["active_per_pair"] + s["draining_per_pair"])
    operations = l["sender_slots"]
    require(operations <= 2 * len(m["services"]) * l["peers"] * l["operations_per_service"],
            "resources", "$.limits.sender_slots",
            "sender capacity exceeds the simultaneous per-service operation ceiling")
    fresh = m["freshness"]
    grants = 0 if none else peers * fresh["grant_requests_per_pair"]
    require(l["assembly_tombstones_per_peer"] >= l["assemblies_per_peer"],
            "resources", "$.limits.assembly_tombstones_per_peer",
            "each active assembly must reserve its future expiry tombstone")
    minimum_counts = {"provider_retained": associations,
                      "provider_scratch": 0 if none else (s["crypto_slots"] if multi_peer else peers * s["crypto_slots"]),
                      "association": associations, "bootstrap": 0 if none else peers * s["preauth_slots"],
                      "sender": operations, "assembly": peers * l["assemblies_per_peer"],
                      "assembly_tombstone": peers * l["assembly_tombstones_per_peer"],
                      "result": operations + grants, "history": 2*(operations + grants), "correlation": operations + grants,
                      "control": l["control_slots"], "application_queue": l["application_queue_slots"],
                      "adapter": l["adapter_slots"], "stacks": 1, "relay_cache": 1,
                      "freshness_tokens": max(0 if none else 1, fresh["tokens_per_principal"] if grants else 0)}
    if multi_peer:
        minimum_counts.update(endpoint_metadata=1, peer_state=peers,
                              identity_context=associations, stream_decoder=peers,
                              admission_owner=1)
    minimum_bytes = {key: l["message_bytes"] for key in ("sender", "assembly", "result", "application_queue")}
    minimum_bytes["assembly_tombstone"] = 48
    encoded_reserve = derived["encoded_frame_bytes"]
    if "tcp_binding" in m:
        encoded_reserve = max(encoded_reserve, m["tcp_binding"]["encoded_mtu"])
    minimum_bytes.update(bootstrap=120, control=encoded_reserve,
                         adapter=encoded_reserve, relay_cache=1)
    if none:
        minimum_bytes.update(provider_retained=0, provider_scratch=0, association=0, bootstrap=0)
    minimum_bytes["result"] = max(l["message_bytes"], 21 if grants else 1)
    minimum_bytes["freshness_tokens"] = 0 if none else max(16 if grants else 0, 1)
    if multi_peer:
        minimum_bytes.update(endpoint_metadata=4096, peer_state=2048,
                             identity_context=64, stream_decoder=512,
                             admission_owner=8192)
    require(l["control_slots"] >= m["timing"]["feedback_buffers"] + grants + 1,
            "resources", "$.limits.control_slots", "grant requests cannot consume receipt/feedback reservation")
    # Same reserve as dmp_reliability_init / dmp_config_admit. Not a stricter policy.
    reserve = min(l["control_slots"], l["adapter_slots"])
    require(reserve > 0 and l["adapter_slots"] > reserve,
            "resources", "$.limits.adapter_slots",
            "adapter slots must exceed the reliability control reserve")
    totals = {}
    for resource in m["resources"]:
        path = "$.resources[" + resource["role"] + "]"
        require(resource["flash_reserved_bytes"] <= resource["flash_limit_bytes"], "resources", path, "linked flash reservation exceeds limit")
        regions = {r["id"]: r["limit_bytes"] for r in resource["regions"]}
        require(len(regions) == len(resource["regions"]), "resources", path, "duplicate memory region")
        charges = {c["component"]: c for c in resource["charges"]}
        completion_rows = peers * l["data_completions_per_peer"] if resource["role"] == "endpoint" else 0
        expected_components = set(minimum_counts)
        if completion_rows:
            expected_components.add("assembly_completion")
        require(set(charges) == expected_components and len(charges) == len(resource["charges"]),
                "resources", path, "each required component must be charged exactly once")
        used = dict.fromkeys(regions, 0)
        for key, charge in charges.items():
            require(charge["region"] in regions, "resources", path, "unknown charged memory region")
            if key == "assembly_completion":
                require(charge["count"] >= completion_rows and charge["bytes_each"] >= DATA_COMPLETION_ROW_BYTES,
                        "resources", path + "." + key, "completion pool cannot cover admitted rows and immutable headers")
                used[charge["region"]] += charge["count"] * charge["bytes_each"]
                continue
            # A relay-only role does not instantiate endpoint state, but keeps
            # explicit nonzero module reservations for its eventual layout.
            no_security_component = none and key in {"provider_retained", "provider_scratch", "association", "bootstrap", "freshness_tokens"}
            count = 0 if no_security_component else (minimum_counts[key] if none and resource["role"] == "endpoint" else (max(1, minimum_counts[key]) if resource["role"] == "endpoint" else 1))
            size = 0 if no_security_component else (minimum_bytes.get(key, 1) if none and resource["role"] == "endpoint" and minimum_counts[key] == 0 else (max(1, minimum_bytes.get(key, 1)) if resource["role"] == "endpoint" else 1))
            if resource["role"] == "relay" and key == "relay_cache":
                count = operations * (derived["fragment_count"] + derived["bootstrap_fragment_count"]) + m["timing"]["max_status"] + m["timing"]["receipt_limit"]
                if not none:
                    count += derived["establishment_frame_reserve"]*s["episode_attempts"]
            if resource["role"] == "relay" and key in {"control", "adapter"}:
                size = encoded_reserve
            require(charge["count"] >= count and charge["bytes_each"] >= size,
                    "resources", path + "." + key, "component pool cannot cover admitted concurrency or whole buffers")
            used[charge["region"]] += charge["count"] * charge["bytes_each"]
        require(all(used[k] <= regions[k] for k in regions), "resources", path, "aggregate simultaneous RAM charges exceed a region limit")
        totals[resource["role"]] = used
    derived["ram_reserved_bytes"] = totals


def validate_manifest_bytes(raw, expected_sha256=None):
    """Return the parsed manifest and validation report from the same original bytes."""
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, "encoding", "$", "input must be 1..262144 bytes")
    require(not raw.startswith(b"\xef\xbb\xbf"), "encoding", "$", "UTF-8 BOM is forbidden")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError as error:
        raise ProfileError("encoding", "$", "invalid UTF-8") from error
    _check_text(text)
    try:
        m = json.loads(text, object_pairs_hook=_pairs, parse_int=_integer,
                       parse_float=_noninteger, parse_constant=_noninteger)
    except (json.JSONDecodeError, RecursionError) as error:
        raise ProfileError("json", "$", "invalid JSON") from error
    _check_surrogates(m)
    contract = m.get("contract") if isinstance(m, dict) else None
    if isinstance(m, dict) and "contract" in m and not isinstance(contract, str):
        raise ProfileError("schema", "$.contract", "contract must be a string")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    _schema(m, schema)
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None:
        require(isinstance(expected_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is not None and
                digest == expected_sha256, "digest", "$", "exact manifest SHA256 mismatch")
    direct, selective = _identity_and_services(m)
    _tcp_bindings(m)
    if m["profile"]["id"] == MULTI_PEER_PROFILE:
        _multi_peer_profile(m)
    else:
        require("multi_peer" not in m, "schema", "$.profile",
                "only the multi-peer profile may contain multi_peer settings")
    _security(m)
    derived = _frames(m, direct)
    _timing(m, selective, derived)
    _establishment(m, derived)
    _relays(m, derived)
    _resources(m, derived)
    return m, {"valid": True, "sha256": digest, "derived": derived}


def validate_bytes(raw, expected_sha256=None):
    return validate_manifest_bytes(raw, expected_sha256)[1]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--expect-sha256")
    args = parser.parse_args(argv)
    try:
        with args.manifest.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        result = validate_bytes(raw, args.expect_sha256)
    except ProfileError as error:
        print(json.dumps({"valid": False, "code": error.code, "path": error.path, "message": error.message}))
        return 1
    except OSError as error:
        print(json.dumps({"valid": False, "code": "io", "path": "$", "message": str(error)}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
