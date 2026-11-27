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


def profile_rows(name, document, report):
    identity, binding, limits = (document[key] for key in ("identity", "binding", "limits"))
    services = sorted(document["services"], key=lambda service: service["id"])
    security = document["security"]
    producer = identity["sample_producer"]
    peers = [node for node in identity["nodes"] if node != producer]
    if (binding["kind"], binding["context"], binding["ttl"], security["mode"], security["noise_mode"]) != (
            "stream-r", "association", 0, "SEC-1", "NNpsk0") or len(peers) != limits["peers"]:
        raise ValueError(f"{name}: qualification requires a direct SEC-1 NNpsk0 deployment")
    charges = {item["component"]: item["count"] for role in document["resources"]
               if role["role"] == "endpoint" for item in role["charges"]}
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


def outputs():
    digests = json.loads((DEPLOYMENTS / "digests.json").read_bytes())["manifests"]
    rows = ["/* Generated by generate_profiles.py from validated deployment manifests. */",
            "#ifndef DMP_QUALIFICATION_PROFILES_H", "#define DMP_QUALIFICATION_PROFILES_H", "",
            "static const qual_profile QUAL_PROFILES[] = {"]
    geometry = ["# Generated by generate_profiles.py from validated deployment manifests.",
                "SERVICE2_ONE_FRAME_BYTES = {"]
    for name, filename in PROFILES.items():
        document, report = validate_manifest_bytes((DEPLOYMENTS / filename).read_bytes(), digests[filename])
        rows.extend(profile_rows(name, document, report))
        maximum = report["derived"]["data_geometry"]["2"]["forward_one_frame_bytes"]
        geometry.append(f'    "{name}": {maximum},')
    rows.extend(["};", "", "#endif", ""])
    geometry.extend(["}", ""])
    return {OUTPUT: "\n".join(rows), GEOMETRY_OUTPUT: "\n".join(geometry)}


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
    return int(bool(stale))


if __name__ == "__main__":
    raise SystemExit(main())
