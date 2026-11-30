"""Generate the ESP-NOW qualification endpoint inputs from validated manifests."""

from pathlib import Path
import argparse
import json
import sys


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from validate_profile import validate_manifest_bytes  # noqa: E402


DEPLOYMENTS = ROOT / "profiles/deployments"
OUTPUT = Path(__file__).with_name("qualification_profiles.h")
GEOMETRY_OUTPUT = Path(__file__).with_name("qualification_profile_geometry.py")
FIXED_ROLES = ("controller", "peer")
PROFILES = {
    "retry-2": "test-direct-sample-retry-2-nnpsk0.json",
    "multi-peer": "test-direct-multi-peer-nnpsk0.json",
}
PERMISSIONS = {"req": "REQ", "read": "REQ", "status": "REQ", "data": "DATA", "result": "RESULT"}
DATA_MODES = {"best-effort": "DMP_DATA_BEST_EFFORT", "acknowledged": "DMP_DATA_ACKNOWLEDGED"}
RECOVERY = {"retry-all": "DMP_PROFILE_RECOVERY_RETRY_ALL", "selective-32": "DMP_PROFILE_RECOVERY_SELECTIVE32"}
ENDPOINT_TIMING_OMIT = {
    "deadline_order", "burst_starts_ms", "inactivity_ms", "max_transfer_airtime_ms", "feedback_buffers"
}
HANDSHAKE_BUDGET = {
    "max_pending": "pending_per_pair", "max_scratch": "crypto_slots",
    "episode_attempts": "episode_attempts", "episode_deadline_ms": "episode_ms",
    "episode_work": "episode_crypto_ms", "episode_traffic": "episode_tx_bytes",
    "restart_backoff_ms": "restart_backoff_ms", "attempt_deadline_ms": "attempt_ms",
    "cached_responses": "duplicate_responses_per_attempt", "global_work": "global_crypto_ms_per_window",
    "ingress_work": "ingress_packets_per_window", "later_episodes": "later_episodes_per_window",
    "admit_burst": "responses_per_window", "admit_window_ms": "response_window_ms",
    "provisional_bytes": "preauth_bytes", "replay_window": "replay_window_bits",
    "failed_aead_limit": "failed_aead_limit", "association_lifetime_ms": "association_ms",
    "confirmation_timeout_ms": "confirmation_timeout_ms", "confirmation_attempts": "confirmation_attempts",
}


def scalar(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return f"{value}U"
    return value


def endpoint_charges(document):
    return next({item["component"]: item["count"] for item in role["charges"]}
                for role in document["resources"] if role["role"] == "endpoint")


def profile_rows(name, document, report):
    identity, binding, limits = (document[key] for key in ("identity", "binding", "limits"))
    services = sorted(document["services"], key=lambda service: service["id"])
    security = document["security"]
    producer = identity["sample_producer"]
    peers = [node for node in identity["nodes"] if node != producer]
    if (binding["kind"], binding["context"], binding["ttl"], security["mode"], security["noise_mode"]) != (
            "stream-r", "association", 0, "SEC-1", "NNpsk0") or len(peers) != limits["peers"]:
        raise ValueError(f"{name}: qualification requires a direct SEC-1 NNpsk0 deployment")
    charges = endpoint_charges(document)
    if (document["freshness"]["grant_nodes"] or document["freshness"]["tokens_per_association"]
            or any(service["freshness"] for service in services)):
        raise ValueError(f"{name}: qualification has no service-0 lease workload or slots")
    fields = {
        "namespace_id": identity["namespace"],
        "default_service": identity["default_service"],
        "security_mode": "DMP_PROFILE_SECURITY_SEC1",
        **{key: value for key, value in limits.items() if not key.startswith("bootstrap_")},
        **{f"{pool}_slots": charges[pool] for pool in ("assembly", "assembly_tombstone", "result", "history", "correlation")},
        **{key: binding[key] for key in ("encoded_mtu", "forward_mtu", "return_mtu", "frame_tx_ms", "synchronous_completion")},
        **{key: value for key, value in document["timing"].items() if key not in ENDPOINT_TIMING_OMIT},
        "tx_borrow": binding["tx_ownership"] == "borrow",
        "origin_route": 0,
        "origin_ttl": binding["ttl"],
    }
    fields["node_id"] = "{ " + ", ".join(map(scalar, (producer, peers[0]))) + " }"
    rows = [f'    {{ .name = "{name}",', f"       .producer = {producer}U,",
            "       .consumers = { " + ", ".join(map(scalar, peers)) + " },",
            "       .config = {", "           .sha256 = {"]
    digest = bytes.fromhex(report["sha256"])
    for offset in range(0, len(digest), 8):
        rows.append("               " + ", ".join(f"0x{byte:02x}U" for byte in digest[offset:offset + 8]) + ",")
    rows.append("           },")
    rows.extend(f"           .{key} = {scalar(value)}," for key, value in fields.items())
    rows.append("           .service_id = { " + ", ".join(scalar(s["id"]) for s in services) + " },")
    rows.append("           .recovery = { " + ", ".join(RECOVERY[s["recovery"]] for s in services) + " },")
    rows.append("           .data = {")
    for service in services:
        policy = service["data"]
        modes = " | ".join(DATA_MODES[mode] for mode in policy["modes"]) or "0U"
        rows.append(f'               {{ .max_bytes = {policy["max_bytes"]}U, .processing_ms = {service["processing_ms"]}U,')
        rows.append(f"                 .modes = {modes},")
        rows.append(f'                 .best_effort_fragmentation = {scalar(policy["best_effort_fragmentation"])},')
        rows.append(f'                 .validate = {scalar(service["schema"] == "DMP-reference/SAMPLE-1/4")} }},')
    geometry = report["derived"]["data_geometry"]["2"]
    if geometry["forward_one_frame_bytes"] != geometry["return_one_frame_bytes"]:
        raise ValueError(f"{name}: qualification transfer counter requires symmetric DATA MTUs")
    rows.extend(["           },", "       },", f'       .service2_one_frame_bytes = {geometry["forward_one_frame_bytes"]}U,',
                 f'       .cipher = {security["cipher"]}U,', f'       .bootstrap_fragments = {limits["bootstrap_fragments"]}U,',
                 "       .handshake_budget = {"])
    rows.extend(f"           .{field} = {security[key]}U," for field, key in HANDSHAKE_BUDGET.items())
    rows.extend(["       },", "       .grants = {"])
    for service in services:
        for acl in service["acl"]:
            # The SAMPLE-1 opcode preflight separates READ/STATUS within REQ.
            permissions = sorted({PERMISSIONS[action] for action in acl["actions"]})
            permits = " | ".join("DMP_ENDPOINT_PERMIT_" + permission for permission in permissions)
            rows.append(f'           {{ {acl["node"]}U, {service["id"]}U, {permits} }},')
    rows.extend(["       },", "    },"])
    return rows


def fixed_retry2_rows(role, document, report):
    if role not in FIXED_ROLES:
        raise ValueError(f"unsupported fixed retry-2 role: {role}")
    identity, binding, limits, security = (
        document[key] for key in ("identity", "binding", "limits", "security")
    )
    producer = identity["sample_producer"]
    consumers = [node for node in identity["nodes"] if node != producer]
    if document["profile"]["id"] != "TEST-DIRECT-SAMPLE-RETRY-2" or document["sample"]["init_attempts"] != 2:
        raise ValueError("fixed storage requires the two-attempt SAMPLE-1 retry-2 profile")
    if producer != 10 or consumers != [20] or limits["peers"] != 1 or limits["fragments"] < 2:
        raise ValueError("fixed retry-2 requires producer 10, consumer 20 and reassembly")
    if any(security[field] != 1 for field in
           ("pending_per_pair", "active_per_pair", "draining_per_pair", "crypto_slots")):
        raise ValueError("fixed retry-2 requires one pending, active and draining association and one crypto slot")

    local, remote = (producer, consumers[0]) if role == "controller" else (consumers[0], producer)
    prefix = f"QUAL_FIXED_RETRY2_{role.upper()}"
    guard = f"DMP_QUALIFICATION_RETRY2_{role.upper()}_STORAGE_H"
    buffers_type = f"qual_retry2_{role}_buffers"

    charges = endpoint_charges(document)
    services = document["services"]
    service2 = next(service for service in services if service["id"] == 2)
    if (limits["message_bytes"], limits["chunk_bytes"], service2["data"]["max_bytes"]) != (1024, 64, 1024):
        raise ValueError("fixed retry-2 pair requires 64-byte fragments and 1024-byte DATA")
    best_effort = max((service["data"]["max_bytes"] for service in services
                       if "best-effort" in service["data"]["modes"]), default=0)
    core_mtu = max(binding["forward_mtu"], binding["return_mtu"])
    if limits["data_completions_per_peer"] != 0 or not best_effort:
        raise ValueError("fixed retry-2 requires SAMPLE-1 staging and no DATA completion pool")

    peers = limits["peers"]
    message_bytes = limits["message_bytes"]
    encoded_mtu = binding["encoded_mtu"]

    def span(count, stride):
        size = count * stride
        if not 0 < size <= 0xFFFFFFFF:
            raise ValueError("fixed retry-2 has an invalid storage dimension")
        return size

    # Each pointer/length pair names a separate object. Public constants
    # keep ABI-dependent metadata and identity state typed in the target compiler.
    pools = (
        ("peer_states", "dmp_endpoint_peer_state", peers, "peer_state_capacity"),
        ("identity_slots", "dmp_identity_slot", span(peers, 2), "identity_capacity"),
        ("senders", "dmp_reliability_sender_slot", limits["sender_slots"], "sender_capacity"),
        ("sender_payload", "uint8_t", span(limits["sender_slots"], message_bytes), "sender_payload_capacity"),
        ("results", "dmp_reliability_result_slot", charges["result"], "result_capacity"),
        ("result_payload", "uint8_t", span(charges["result"], message_bytes), "result_payload_capacity"),
        ("history", "dmp_reliability_history_slot", charges["history"], "history_capacity"),
        ("history_metadata", "uint8_t", (charges["history"], "DMP_RELIABILITY_METADATA_BYTES"), "history_metadata_capacity"),
        ("correlations", "dmp_reliability_correlation_slot", charges["correlation"], "correlation_capacity"),
        ("correlation_metadata", "uint8_t", (charges["correlation"], "DMP_RELIABILITY_METADATA_BYTES"), "correlation_metadata_capacity"),
        ("adapters", "dmp_reliability_adapter_slot", limits["adapter_slots"], "adapter_capacity"),
        ("frames", "uint8_t", span(limits["adapter_slots"], encoded_mtu), "frame_capacity"),
        ("stream_tx", "uint8_t", encoded_mtu, "stream_tx_capacity"),
        ("stream_rx", "uint8_t", span(peers, report["derived"]["encoded_frame_bytes"]), "stream_rx_capacity"),
        ("assemblies", "dmp_reassembly_slot", charges["assembly"], "assembly_capacity"),
        ("tombstones", "dmp_reassembly_tombstone", charges["assembly_tombstone"], "tombstone_capacity"),
        ("assembly_payload", "uint8_t", span(charges["assembly"], message_bytes), "assembly_payload_capacity"),
        ("assembly_metadata", "uint8_t", (charges["assembly"], "DMP_REASSEMBLY_METADATA_BYTES"), "assembly_metadata_capacity"),
        ("fragment_message", "uint8_t", span(peers, best_effort), "fragment_message_capacity"),
        ("fragment_frame", "uint8_t", core_mtu, "fragment_frame_capacity"),
    )
    rows = [
        "/* Generated by generate_profiles.py from the validated retry-2 manifest. */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        '#include "dmp/endpoint.h"',
        "",
        f"#define {prefix}_NODE {local}U",
        f"#define {prefix}_PEERS {peers}U",
        f'#define {prefix}_SCRATCH {security["crypto_slots"]}U',
        f"#define QUAL_FIXED_RETRY2_CORE_MTU {core_mtu}U",
        f"#define QUAL_FIXED_RETRY2_ENCODED_MTU {encoded_mtu}U",
        "",
    ]
    declarations = []
    for field, kind, count, _ in pools:
        extent = scalar(count)
        if isinstance(count, tuple):
            slots, stride = count
            rows.extend([f"_Static_assert({slots}U <= SIZE_MAX / {stride},",
                         f'               "{field} storage overflows size_t");'])
            extent = f"(size_t){slots}U * {stride}"
        declarations.append(f"    {kind} {field}[{extent}];")
    rows.extend(["", "typedef struct {", *declarations,
        f"}} {buffers_type};",
        "",
        "/* Bind caller-owned arrays. The caller supplies the admitted manifest,",
        " * transport, immutable grants, application hooks and SEC-1 admission arena. */",
        f"static inline void qual_retry2_{role}_storage_init(",
        f"    dmp_endpoint_storage *storage, {buffers_type} *backing)",
        "{",
        "    *storage = (dmp_endpoint_storage){",
        "        .framing_mode = DMP_ENDPOINT_FRAMING_STREAM_R,",
        "        .context = {",
        f'            .local = {{ .namespace_id = {identity["namespace"]}U, .origin_id = {local}U }},',
        f'            .peer = {{ .namespace_id = {identity["namespace"]}U, .origin_id = {remote}U }},',
        "            .security = 1U,",
        "        },",
        f'        .handshake_max_pending = {span(peers, security["pending_per_pair"])}U,',
        f"        .handshake_max_scratch = {prefix}_SCRATCH,",
        f'        .handshake_global_work = {security["global_crypto_ms_per_window"]}U,',
        f'        .handshake_ingress_work = {security["ingress_packets_per_window"]}U,',
    ])
    for field, kind, _, capacity in pools:
        rows.append(f"        .{field} = backing->{field},")
        size = f"sizeof(backing->{field})"
        if kind != "uint8_t":
            size += f" / sizeof(backing->{field}[0])"
        rows.append(f"        .{capacity} = {size},")
    rows.extend(["    };", "}", "", "#endif", ""])
    return rows


def outputs():
    digests = json.loads((DEPLOYMENTS / "digests.json").read_bytes())["manifests"]
    rows = ["/* Generated by generate_profiles.py from validated deployment manifests. */",
            "#ifndef DMP_QUALIFICATION_PROFILES_H", "#define DMP_QUALIFICATION_PROFILES_H", "",
            "static const qual_profile QUAL_PROFILES[] = {"]
    geometry = ["# Generated by generate_profiles.py from validated deployment manifests.",
                "SERVICE2_ONE_FRAME_BYTES = {"]
    fixed = {}
    for name, filename in PROFILES.items():
        document, report = validate_manifest_bytes((DEPLOYMENTS / filename).read_bytes(), digests[filename])
        if name == "retry-2":
            for role in FIXED_ROLES:
                path = Path(__file__).with_name(f"qualification_retry2_{role}_storage.h")
                fixed[path] = "\n".join(fixed_retry2_rows(role, document, report))
        else:
            rows.append("#ifndef DMP_QUAL_FIXED_RETRY2")
        rows.extend(profile_rows(name, document, report))
        if name != "retry-2":
            rows.append("#endif")
        maximum = report["derived"]["data_geometry"]["2"]["forward_one_frame_bytes"]
        geometry.append(f'    "{name}": {maximum},')
    rows.extend(["};", "", "#endif", ""])
    geometry.extend(["}", ""])
    return {OUTPUT: "\n".join(rows), GEOMETRY_OUTPUT: "\n".join(geometry), **fixed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    stale = []
    for path, generated in outputs().items():
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != generated:
                stale.append(path.name)
        else:
            path.write_text(generated, encoding="utf-8", newline="\n")
    if stale:
        print("stale qualification profile inputs: " + ", ".join(stale), file=sys.stderr)
        print("Run python tests/embedded/espnow_dmp/generate_profiles.py to regenerate.",
              file=sys.stderr)
    return int(bool(stale))


if __name__ == "__main__":
    raise SystemExit(main())
