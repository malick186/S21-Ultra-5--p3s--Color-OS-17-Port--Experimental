#!/usr/bin/env python3
"""Check the currently staged p3s candidate and report release signing readiness."""

import argparse
import json
from pathlib import Path


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def read_exit(path):
    return int(path.read_text().strip())


def preflight(project):
    release = project / "release-signing"
    assembly = project / "integration-build" / "artifacts"
    target = read_json(release / "trust-evidence.json")
    host = read_json(release / "host-package-avb-receipt.json")
    geometry = read_json(assembly / "avb-bound-super-geometry.json")
    exact_vintf_exit = read_exit(assembly / "assembled-vintf.log.exit")
    policies = project / "policy-integration"
    exact_policy_cases = {name: read_exit(policies / name / "strict.exit")
                          for name in ("test-donor-prior", "test-donor-prior-projection")}
    stock_policy = read_json(policies / "coloros-stock-conflicts.json")
    stock_policy_assertions = stock_policy["assertion_diagnostics"]
    apex = read_json(project / "runtime-fix" / "signed-fixture-v3" / "signed-readback.json")
    published_key = (release / "aosp-public-testkey-sha256.txt").read_text().strip()
    previous_key = target["prior_recovery"]["prior_recovery_zip_certificate_sha256_der"]
    if not host["host_trust_only"] or host["required_target_trust_established"]:
        raise ValueError("Host AVB proof has an unexpected trust scope")
    preserved = {entry["partition"] for entry in target["stock_c2"]["vbmeta"]["descriptors"]
                 if entry["kind"] == "AvbChainPartitionDescriptor"}
    partition_sizes = geometry["partition_bytes"]
    host_fit = all(partition_sizes[part] == size
                   for part, size in host["vbmeta_system"]["rebuilt_partition_bytes"].items())
    host_checks = all((
        host["vbmeta"]["flags"] == 0,
        host["vbmeta_system"]["flags"] == 0,
        set(host["vbmeta_system"]["hashtree_partitions"]) == set(partition_sizes),
        len(partition_sizes) == 13,
        host_fit,
        set(host["vbmeta"]["preserved_stock_chain_slots"]) == preserved,
    ))
    gate_status = {
        "zero_flags_complete_host_avb": {"passed": host_checks},
        "exact_assembled_vintf": {"passed": exact_vintf_exit == 0, "exit": exact_vintf_exit},
        "candidate_strict_selinux": {
            "passed": False,
            "exact_donor_and_retained_stock_assertion_diagnostics": stock_policy_assertions,
            "prior_vendor_experiment_exits": exact_policy_cases,
            "scope": "The assembled candidate has no successful strict-policy receipt.",
        },
        "production_runtime_apex_identity": {
            "passed": False,
            "host_payload_and_container_signatures_verified": (
                apex["avb_hashtree_verified"] and apex["apk_signature_v3_verified"]),
            "scope": "The tested runtime APEX used disposable fixture signing keys.",
        },
        "target_bootloader_signer_trust": {
            "passed": target["target_owner_avb_key_hardware_acceptance_established"],
            "historical_verified_boot_state": target["prior_device"]["ro.boot.verifiedbootstate"],
            "stock_public_key_sha256": target["stock_c2"]["vbmeta"]["embedded_public_key_sha256"],
        },
        "production_recovery_certificate": {
            "passed": False,
            "historical_zip_signer_sha256": previous_key,
            "historical_zip_signer_is_public_aosp_testkey": previous_key == published_key,
            "scope": "Only historical test-key acceptance is evidenced by both recovery logs.",
        },
    }
    final_plan = project / "policy-release" / "assembled-component-plan.json"
    if final_plan.is_file():
        candidate = read_json(final_plan)
        policy = candidate["selinux"]
        gate_status["zero_flags_complete_host_avb"]["scope"] = (
            "Earlier host fixtures using disposable test keys."
        )
        gate_status["exact_assembled_vintf"] = {
            "passed": candidate["exact_assembled_vintf_exit"] == 0,
            "exit": candidate["exact_assembled_vintf_exit"],
        }
        gate_status["candidate_strict_selinux"] = {
            "passed": (
                policy["strict_compiler_exit"] == 0
                and policy["permissive_domains"] == 0
                and policy["kernel_forces_enforcing"]
            ),
            "exact_donor_and_retained_stock_assertion_diagnostics": policy["original_compiler_diagnostics"],
            "policy_sha256": policy["policy_sha256"],
            "scope": "Final host-validated split policy and kernel configuration.",
        }
        gate_status["production_recovery_certificate"]["scope"] = (
            "The exact stock C2 recovery contains Samsung certificates. Both saved custom recoveries "
            "contain AOSP test and LineageOS certificates. A matching owner signer was unavailable."
        )
    blocked = [name for name, data in gate_status.items() if not data["passed"]]
    return {"model": geometry["model"], "samsung_base": geometry["p3s_stock"],
            "gates": gate_status, "blocked_by": blocked,
            "production_signing_ready": not blocked, "scope": "Offline preflight only"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = preflight(args.project)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    if result["blocked_by"]:
        print("Production signing is blocked by " + ", ".join(result["blocked_by"]) + ".")
        raise SystemExit(78)
    print("All recorded signing gates passed.")


if __name__ == "__main__":
    main()
