#!/usr/bin/env python3
"""Validate and package this build's source patches and host readback evidence."""

import argparse
import hashlib
import json
from pathlib import Path
import zipfile


FILES = (
    "kernel-fix/p3s-netlink-functionfs.patch",
    "kernel-fix/Build-PatchedSelinux.sh",
    "kernel-fix/Check-Xperms.py",
    "kernel-fix/artifacts/selinux-objects-sha256.txt",
    "overlay-build/README.md",
    "overlay-build/inspect-merge.py",
    "overlay-build/inspect-p3s-boot-reference.py",
    "overlay-build/build-p3s-mount-config.py",
    "overlay-build/mount-audit/with-without-userxattr.json",
    "overlay-build/p3s-mount-config/fstab.exynos2100",
    "overlay-build/p3s-mount-config/coloros-p3s-init-product-overlays.patch",
    "overlay-build/p3s-mount-config/mount-config-report.json",
    "runtime-fix/README.md",
    "runtime-fix/audit-arm32.py",
    "runtime-fix/extract-inputs.sh",
    "runtime-fix/extract-platform-libs.sh",
    "runtime-fix/prepare-runtime.py",
    "runtime-fix/sign-runtime.py",
    "runtime-fix/stage-system.py",
    "runtime-fix/run-arm32-link-check.sh",
    "runtime-fix/run-arm32-smoke.sh",
    "runtime-fix/arm32-smoke.S",
    "runtime-fix/test-signing.sh",
    "runtime-fix/payload-v2/readback.json",
    "runtime-fix/signed-fixture-v3/signed-readback.json",
    "runtime-fix/arm32-dependencies-v3.json",
    "runtime-fix/stock-link-only/status.txt",
    "runtime-fix/system-stage/stage.json",
    "policy-integration/README.md",
    "policy-integration/Run-EnforcingPolicyChecks.sh",
    "policy-integration/Summarize-CilConflicts.py",
    "policy-integration/Stage-P3sHalSupplement.py",
    "policy-integration/coloros-stock-conflicts.json",
    "policy-integration/stock-hal-context-audit.json",
    "policy-integration/hal-supplement/system/etc/vintf/compatibility_matrix.p3s-stock-hal.xml",
    "integration-build/fixture-plan.json",
    "integration-build/Prepare-FixturePlan.py",
    "integration-build/Compose-PartitionTar.py",
    "integration-build/Verify-PartitionFixture.py",
    "integration-build/Build-PartitionFixture.sh",
    "integration-build/Stage-P3sBootFixture.py",
    "integration-build/Check-FixtureVintf.sh",
    "integration-build/artifacts/boot-fixture-readback.json",
    "integration-build/artifacts/system.readback.json",
    "integration-build/artifacts/system_ext.readback.json",
    "integration-build/artifacts/integrated-super-geometry.json",
    "validation/Validate-SuperGeometry.py",
    "validation/vintf-probe.py",
)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def symbol_crcs(path):
    rows = (line.split() for line in path.read_text().splitlines())
    return {(row[1], row[2]): row[0] for row in rows}


def collect(project):
    integration = project / "integration-build" / "artifacts"
    kernel = project / "kernel-fix" / "artifacts"
    baseline = Path("/opt/codex-kernel/p3s-stability13-log-only/out")
    previous = symbol_crcs(baseline / "Module.symvers")
    rebuilt = symbol_crcs(kernel / "Module.symvers")
    if len(rebuilt) != 11962 or any(previous.get(key) != crc for key, crc in rebuilt.items()):
        raise ValueError("Rebuilt kernel symbol CRCs differ from the known p3s baseline")
    config_hash = sha256(kernel / "rebuilt-kernel.config")
    if config_hash != sha256(baseline / ".config"):
        raise ValueError("The rebuilt and original kernel configs differ")
    if "OBJCOPY arch/arm64/boot/Image" not in (kernel / "kbuild-image.log").read_text():
        raise ValueError("Missing full kernel link evidence")

    boot = read_json(integration / "boot-fixture-readback.json")
    if sha256(kernel / "Image") != boot["kernel_sha256"]:
        raise ValueError("Boot readback identifies a different kernel")
    geometry = read_json(integration / "integrated-super-geometry.json")
    filesystem_images = {}
    for partition in ("system", "system_ext"):
        image = integration / f"{partition}.host-fixture.erofs"
        if image.stat().st_size != geometry["partition_bytes"][partition]:
            raise ValueError(f"The {partition} size differs from the liblp readback")
        checksum, _ = (integration / f"{partition}.image-sha256.txt").read_text().split(maxsplit=1)
        if sha256(image) != checksum:
            raise ValueError(f"Readback checksum differs for {partition}")
        filesystem_images[partition] = {"bytes": image.stat().st_size, "sha256": checksum}

    if (integration / "assembled-vintf.log.exit").read_text().strip() != "65":
        raise ValueError("Unexpected assembled VINTF status")
    if (integration / "assembled-vintf-policy-declaration-control.log.exit").read_text().strip() != "0":
        raise ValueError("The temporary VINTF control did not pass")
    policy = read_json(project / "policy-integration/coloros-stock-conflicts.json")
    return {
        "target": {"model": "SM-G998B", "vendor_device": "p3s", "stock_build": "G998BXXSJHZC2"},
        "donor": "CPH2747_17.0.1.203(EX01)",
        "release_ready": False,
        "kernel": {
            "image_sha256": boot["kernel_sha256"],
            "config_sha256": config_hash,
            "matching_exported_symbol_crcs": len(rebuilt),
            "previous_module_only_exports": len(previous) - len(rebuilt),
        },
        "filesystem_images": filesystem_images,
        "group_headroom_before_final_image_signing_bytes": geometry["allocation_group_headroom_bytes"],
        "vintf": {"assembled_status": "INCOMPATIBLE", "blocked_by": "SELinux API 30.0",
                  "temporary_declaration_only_control": "COMPATIBLE"},
        "strict_policy_assertion_conflicts": policy["assertion_diagnostics"],
        "phone_writes_in_this_pass": 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--avb-proof", type=Path)
    args = parser.parse_args()
    project = args.project
    contents = {name: (project / name).read_bytes() for name in FILES}
    contents["README.md"] = (project / "integration-build/README.md").read_bytes()
    summary = collect(project)
    if args.avb_proof:
        avb = read_json(args.avb_proof)
        layout = project / "integration-build/artifacts/avb-bound-super-geometry.json"
        geometry = read_json(layout)
        if avb["flags"] != {"vbmeta": 0, "vbmeta_system": 0}:
            raise ValueError("The AVB lab chain has unexpected verification flags")
        if geometry["partition_bytes"] != {part: item["logical_bytes_with_footer"]
                                            for part, item in avb["descriptors"].items()}:
            raise ValueError("AVB descriptor readback and the measured logical layout disagree")
        if set(avb["verified_full_hashtree_payloads_in_this_pass"]) != {"system", "system_ext", "vendor", "odm"}:
            raise ValueError("Incomplete AVB hashtree verification")
        contents["logical-avb-lab-proof.json"] = args.avb_proof.read_bytes()
        contents["overlay-build/prove-avb-chain.py"] = (project / "overlay-build/prove-avb-chain.py").read_bytes()
        contents["integration-build/artifacts/avb-bound-super-geometry.json"] = layout.read_bytes()
        summary["logical_avb_lab_proof"] = "logical-avb-lab-proof.json"
        summary["group_headroom_with_lab_avb_bytes"] = geometry["allocation_group_headroom_bytes"]
    contents["build-summary.json"] = (json.dumps(summary, indent=2) + "\n").encode()
    contents["SHA256SUMS.txt"] = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                                        for name, data in sorted(contents.items())).encode()
    with zipfile.ZipFile(args.output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name, data in sorted(contents.items()):
            archive.writestr(name, data)
    with zipfile.ZipFile(args.output) as archive:
        if archive.testzip() or any(archive.read(name) != data for name, data in contents.items()):
            raise ValueError("Evidence ZIP did not match its inputs")
    print(f"Verified {len(contents)} files in {args.output.name}")


if __name__ == "__main__":
    main()
