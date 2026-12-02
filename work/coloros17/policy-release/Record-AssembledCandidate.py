#!/usr/bin/env python3
"""Bind the p3s host checks and planned liblp layout to the exact staged images."""

import argparse
import json
from pathlib import Path
import runpy


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def planned_hashtree_bytes(module, path):
    handler = module["ImageHandler"](str(path), read_only=True)
    if handler.is_sparse:
        raise ValueError(f"{path.name} is sparse")
    data_bytes = handler.image_size
    handler.seek(data_bytes - module["AvbFooter"].SIZE)
    footer = handler.read(module["AvbFooter"].SIZE)
    if footer.startswith(b"AVBf"):
        data_bytes = module["AvbFooter"](footer).original_image_size
    if data_bytes < 4096 or data_bytes % 4096:
        raise ValueError(f"{path.name} is not aligned for a 4 KiB hashtree")
    _, tree_bytes = module["calc_hash_level_offsets"](data_bytes, 4096, 32)
    # The staged format reserves one block for the descriptor and one for the footer.
    return data_bytes + tree_bytes + 2 * 4096


def record(project, avbtool, tools):
    release = project / "policy-release"
    signing = project / "release-signing"
    files = release / "fixtures"
    donor = project / "firmware" / "donor-eu203"
    compiler = release / "compiler" / "strict-precise-v4"
    stock = read_json(project / "stock-build-reference" / "stock-reference.json")
    donor_manifest = read_json(project / "donor-research" / "eu-donor-range-manifest.json")
    components = runpy.run_path(str(signing / "avb-components.py"))
    geometry = runpy.run_path(str(project / "validation" / "Validate-SuperGeometry.py"))
    avb = runpy.run_path(str(avbtool))

    def verified_image(path, expected, future_bytes):
        image = components["segment"](project / path)
        if image["sha256"] != expected:
            raise ValueError(f"{path} differs from the validated image")
        image["path"] = path
        image["planned_partition_bytes"] = future_bytes or image["bytes"]
        print(f"Verified {path}", flush=True)
        return image

    donor_core = {row["name"]: row["sha256"] for row in read_json(donor / "verified-core-images.json")}
    donor_aux = {row["partition"]: row["partition_sha256"]
                 for row in read_json(donor / "aux-avb-verification.json")["records"]}
    dynamic = {}
    for name in components["MUTABLE"]:
        if name in ("system", "system_ext"):
            path = files / f"{name}.host-fixture.erofs"
            expected = (files / f"{name}.image-sha256.txt").read_text().split()[0]
        else:
            path = files / f"{name}.policy-fixture.img"
            provenance = read_json(files / f"{name}.provenance.json")
            if provenance["revision"] != "v4":
                raise ValueError(f"Stale {name} policy image")
            expected = provenance["fixture_sha256"]
        dynamic[name] = verified_image(
            path.relative_to(project).as_posix(), expected, planned_hashtree_bytes(avb, path)
        )
    for name in components["UNCHANGED"]:
        directory = "core-images" if name == "product" else "aux-images"
        expected = donor_core[name] if name == "product" else donor_aux[name]
        path = donor / directory / f"{name}.img"
        dynamic[name] = verified_image(path.relative_to(project).as_posix(), expected, None)

    boots = release / "boot-fixtures"
    boot_receipt = read_json(boots / "boot-fixture-readback.json")
    physical = {name: verified_image(
        (boots / f"{name}.host-fixture").relative_to(project).as_posix(),
        boot_receipt["verified"][f"{name}.host-fixture"]["sha256"], None
    ) for name in ("boot", "vendor_boot")}
    dtbo = read_json(signing / "dtbo.kernel-paired.receipt.json")
    if not (
        dtbo["paired_boot_sha256"] == physical["boot"]["sha256"]
        and dtbo["linked_rebuilt_kernel_sha256"] == boot_receipt["kernel_sha256"]
        and dtbo["other_table_bytes_preserved"]
    ):
        raise ValueError("The boot image and DTBO came from different kernel builds")
    limits = read_json(signing / "trust-evidence.json")["selected_partition_bytes"]
    physical["dtbo"] = verified_image(
        "release-signing/dtbo.kernel-paired.unsigned",
        dtbo["candidate_dtbo_unsigned_sha256"], limits["dtbo"]
    )
    if any(max(record["bytes"], record["planned_partition_bytes"]) > limits[name]
           for name, record in physical.items()):
        raise ValueError("A physical image exceeds its stock PIT capacity")
    sizes = {name: dynamic[name]["planned_partition_bytes"]
             for name in geometry["DONOR"] + geometry["TARGET"]}
    layout = geometry["test_geometry"](stock, donor_manifest, tools, sizes)
    layout["coloros_donor"] = "CPH2747_17.0.1.203(EX01)"
    (release / "assembled-super-geometry.json").write_text(json.dumps(layout, indent=2) + "\n")

    policy_sha = components["segment"](compiler / "compiler-check-only.policy")["sha256"]
    policy_selection = read_json(files / "split-policy-selection-v4.json")
    audit = read_json(compiler / "policy-audit.json")
    contexts = read_json(compiler / "context-audit.json")
    enforcement = dict(
        row.split("=", 1)
        for row in (files / "compiled-policy-gate.txt").read_text().splitlines()
        if "=" in row
    )
    installed_policy = (files / "installed-policy-selection.txt").read_text().splitlines()[0].split()[1]
    runtime = release / "runtime-audit"
    launch = read_json(runtime / "strict-precise-v4-launch-gates.json")
    functional = read_json(runtime / "strict-precise-v4-functional-gates.json")
    boot_grants = launch["policies"]["candidate"]
    kernel_flags = (release / "kernel-with-symbols" / "rebuilt-kernel.config").read_text().splitlines()
    if not (
        int((compiler / "strict.exit").read_text()) == 0
        and int((files / "assembled-vintf.log.exit").read_text()) == 0
        and installed_policy == policy_selection["selected_policy_sha256"] == policy_sha
        and policy_selection["three_selection_stamps_match"]
        and enforcement["permissive_domains"] == "0"
        and enforcement["policy_version"] == "31"
        and "CONFIG_SECURITY_SELINUX_ALWAYS_ENFORCE=y" in kernel_flags
        and audit["all_removed_grants_exactly_match_resolved_conflicts"]
        and audit["total_added_grants"] == 0
        and not contexts["invalid_contexts"]
        and launch["preservation_gate"]["pass"]
        and boot_grants["policy_sha256"] == functional["policy_sha256"]["candidate"] == policy_sha
        and functional["counts"]["candidate"] == functional["counts"]["diagnostic"]
    ):
        raise ValueError("The staged policy or VINTF results failed the host checks")

    return {
        "model": "SM-G998B",
        "samsung_build": "G998BXXSJHZC2",
        "donor": layout["coloros_donor"],
        "scope": "Host-validated image inputs and estimated post-signing partition sizes.",
        "dynamic_inputs": dynamic,
        "physical_inputs": physical,
        "planned_vbmeta_partition_bytes": {name: limits[name] for name in ("vbmeta", "vbmeta_system")},
        "super_group_headroom_bytes": layout["allocation_group_headroom_bytes"],
        "selinux": {
            "policy_sha256": policy_sha,
            "original_compiler_diagnostics": read_json(
                project / "policy-integration" / "coloros-stock-conflicts.json"
            )["assertion_diagnostics"],
            "strict_compiler_exit": 0,
            "removed_ordinary_grants": audit["total_removed_ordinary_grants"],
            "removed_extended_ioctl_grants": audit["total_removed_extended_ioctl_grants"],
            "added_grants": audit["total_added_grants"],
            "unique_contexts_validated": contexts["unique_contexts"],
            "policy_version": 31,
            "permissive_domains": 0,
            "kernel_forces_enforcing": True,
            "tested_service_transitions": boot_grants["non_init_service_transitions"],
            "preserved_launch_and_storage_grants": boot_grants["permissions_by_result"]["allowed"],
            "preserved_additional_service_grants": functional["counts"]["candidate"]["allowed"],
        },
        "exact_assembled_vintf_exit": 0,
        "published_flashable_package": False,
        "release_signing_pending": [
            "Existing owner signing identity trusted by the intended recovery",
            "Owner verified-boot identity and acceptance on the target",
            "Stable runtime APEX signatures and activation on the target",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("avbtool", type=Path)
    parser.add_argument("liblp_tools", type=Path)
    args = parser.parse_args()
    project = args.project.resolve()
    result = record(project, args.avbtool, args.liblp_tools)
    output = project / "policy-release" / "assembled-component-plan.json"
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
