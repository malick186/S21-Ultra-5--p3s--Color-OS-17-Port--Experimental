#!/usr/bin/env python3
"""Package the completed offline evidence for this specific p3s port attempt."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import zipfile


VALIDATION = Path(__file__).resolve().parent
PROJECT = VALIDATION.parent
PROBE = VALIDATION / "platform-probe"
DONOR = PROJECT / "firmware" / "donor-eu203"
MAPPING_CASES = {
    "aosp_15_r1_platform": "compile-results-modern-c31",
    "p3s_rc1_platform": "compile-results-prior-reference-c31",
    "p3s_rc1_platform_and_system_ext": "compile-results-prior-full-mapping-c31",
}
WORKSPACE_REPORTS = (
    "README.md", "kernel-mount.md", "vintf-report.md", "vintf-compatibility-results.json",
    "vndk-linker-report.md", "super-geometry.json", "donor-overlay-precedence.json",
)
WORKSPACE_TOOLS = (
    "Validate-SuperGeometry.py", "Inspect-DonorOverlays.py", "vintf-stage.py", "vintf-run.sh",
    "vintf-probe.py", "vintf-summarize.py", "platform-probe/Run-PolicyChecks.sh",
    "platform-probe/inspect_policy_binary.c", "platform-probe/Inspect-P3sReference.sh",
    "platform-probe/Recover-P3sReference.sh",
)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def read_digests(path):
    digests = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        digest, location = line.split(maxsplit=1)
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"Invalid checksum in {path.name}")
        location = location.partition("/platform-probe/")[2] or location
        digests[location] = digest
    return digests


def collect_policy():
    cases = {}
    for label, case_directory in MAPPING_CASES.items():
        result = PROBE / case_directory
        details = (result / "strict.log").read_text(encoding="utf-8")
        conflicts = Counter(
            filename.partition("/platform-probe/")[2] or Path(filename).name
            for filename in re.findall(r"(?m)^neverallow check failed at (.+?):\d+", details)
        )
        binary = {}
        for name, value in re.findall(r"(?m)^(\w+)=(\d+)$",
                                      (result / "binary-feature-readback.txt").read_text(encoding="utf-8-sig")):
            binary[name] = int(value)
        if (binary.get("policy_version") != 31 or binary.get("nlmsg_avtab_entries", 0) == 0
                or binary.get("netlink_xperm_capability") != 1):
            raise ValueError(f"Missing netlink features in the diagnostic from {label}")
        cases[label] = {
            "policy_binary_version": int((result / "policy-version.txt").read_text()),
            "android_init_flags_compile_exit": int((result / "android-init-flags.exit").read_text()),
            "strict_compile_exit": int((result / "strict.exit").read_text()),
            "strict_neverallow_diagnostics": sum(conflicts.values()),
            "strict_diagnostics_by_source": dict(conflicts),
            "diagnostic_binary_readback": binary,
            "input_sha256": read_digests(result / "input-sha256.txt"),
        }
    return {
        "scope": "Host-only CIL and diagnostic binary checks. No policy was loaded.",
        "tool": "SELinux Project secilc 3.11 and static libsepol 3.11",
        "tool_sha256": next(iter(read_digests(PROBE / MAPPING_CASES["aosp_15_r1_platform"]
                                               / "compiler-sha256.txt").values())),
        "source_tarball_sha256": {
            "libsepol-3.11.tar.gz": "79f3d2c88f44b7eb5cf54d9792e03232297e17f97a179163f2750099a00f164d",
            "secilc-3.11.tar.gz": "1fb7de005d35ae0ac6ff8f8fc955d08a15b5c1a67e961b97ef987576af0db11a",
        },
        "reference_system_sha256": "084f0f4d59f01702acc8d112b8734b76cf1809a37e337378fdcdf6c8fffececc",
        "reference_file_sha256": read_digests(PROBE / "prior-verified" / "reference-file-sha256.txt"),
        "vendor_mapping_required": "30.0",
        "android_init_diagnostic_flags": ["-m", "-M", "true", "-G", "-N", "-c", "31"],
        "strict_also_checks_neverallow": True,
        "stock_precompiled_policy_matches": read_json(PROBE / "precompiled-comparison.json"),
        "mapping_cases": cases,
        "kernel": {"maximum_policy_version": 31, "implements_netlink_xperm": False},
    }


def collect_inputs(geometry):
    core = read_json(DONOR / "verified-core-images.json")
    auxiliary = read_json(DONOR / "aux-avb-verification.json")
    stock = read_json(PROJECT / "stock-build-reference" / "stock-reference.json")
    donors = read_json(PROJECT / "donor-research" / "eu-donor-range-manifest.json")
    chain = read_json(DONOR / "verification-images" / "verified-donor-chain.json")
    donor_parts = {part["name"]: part for part in donors["partitions"]}
    for record in core:
        expected = donor_parts[record["name"]]
        if record["bytes"] != expected["image_bytes"] or record["sha256"] != expected["sha256"]:
            raise ValueError("Core image verification differs from the OTA manifest")
    for record in auxiliary["records"]:
        expected = donor_parts[record["partition"]]
        if (record["packed_bytes"] != expected["image_bytes"] or
                record["partition_sha256"] != expected["sha256"] or not record["signature_verified"] or
                not record["matches_donor_vendored_public_key"]):
            raise ValueError("Auxiliary image verification differs from the OTA manifest or OEM key")
    auxiliary_hashtrees = {}
    for name in ("aux-avb-hashtree.log", "my_product-native-hashtree.log", "my_stock-native-hashtree.log"):
        receipt = (DONOR / name).read_text(encoding="utf-8-sig")
        for partition, filesystem_bytes in re.findall(
            r"(?m)^(my_\w+): Successfully verified sha256 hashtree .* for image of (\d+) bytes$",
            receipt,
        ):
            auxiliary_hashtrees[partition] = int(filesystem_bytes)
    if auxiliary_hashtrees != {part["partition"]: part["filesystem_bytes"] for part in auxiliary["records"]}:
        raise ValueError("The AVB checks do not cover all eight exact auxiliary images")
    sizes = {record["name"]: record["bytes"] for record in core + stock["stockImages"]}
    sizes.update({item["partition"]: item["packed_bytes"] for item in auxiliary["records"]})
    if sizes != geometry["partition_bytes"] or len(core) != 3 or len(auxiliary["records"]) != 8:
        raise ValueError("The full verified image set differs from the actual geometry check")
    signed = {part["partition"]: part for part in chain["signed_vbmeta"]}
    tree_matches = {part["partition"] for part in chain["core_hashtrees"]
                    if part["signed_and_footer_descriptors_match"]}
    if (set(signed) != {"vbmeta", "vbmeta_system", "vbmeta_vendor"}
            or not all(part["signature_verified"] for part in signed.values())
            or not all(signed[name]["top_level_chain_key_matches"] for name in ("vbmeta_system", "vbmeta_vendor"))
            or tree_matches != {part["name"] for part in core}):
        raise ValueError("The verified donor chain does not match the core set")
    return {
        "stock_build": stock["stockRestore"]["stockBuild"],
        "stock_archive_sha256": stock["stockRestore"]["archiveSha256"].lower(),
        "stock_partitions": stock["stockImages"],
        "stock_filesystem_validation": "Both exact ext4 images passed read-only e2fsck -fn.",
        "donor_build": donors["version"],
        "donor_core": core,
        "donor_filesystem_validation": "All eleven exact donor images passed the full-data fsck.erofs --extract check.",
        "donor_core_validation": "Full AVB data-tree verification. The unsigned local core footers "
                                 "match the hashtree descriptors from the verified donor chain.",
        "donor_auxiliary": auxiliary,
        "donor_auxiliary_verified_avb_hashtree_filesystem_bytes": auxiliary_hashtrees,
        "donor_verification_partitions": read_json(DONOR / "verification-images" / "verified-images.json"),
        "donor_verification_chain": chain,
        "release_ready": False,
        "phone_writes_in_this_pass": 0,
    }


def build_bundle(output):
    geometry = read_json(VALIDATION / "super-geometry.json")
    overlays = read_json(VALIDATION / "donor-overlay-precedence.json")
    if not overlays["complete"] or len(overlays["rows"]) != 9:
        raise ValueError("The overlay source directory check must be complete")
    files = {name: (VALIDATION / name).read_bytes() for name in WORKSPACE_REPORTS}
    for name in WORKSPACE_TOOLS:
        files[f"tools/{name}"] = (VALIDATION / name).read_bytes()
    files["policy-probe.json"] = (json.dumps(collect_policy(), indent=2) + "\n").encode()
    files["input-verification.json"] = (json.dumps(collect_inputs(geometry), indent=2) + "\n").encode()
    files["SHA256SUMS.txt"] = "".join(f"{hashlib.sha256(content).hexdigest()}  {name}\n"
                                      for name, content in sorted(files.items())).encode()
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name, content in sorted(files.items()):
            archive.writestr(name, content)
    with zipfile.ZipFile(output) as archive:
        if archive.testzip() or any(archive.read(name) != content for name, content in files.items()):
            raise ValueError("Validation ZIP failed readback")
    print(f"Verified {len(files)} files in {output.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build_bundle(args.output)


if __name__ == "__main__":
    main()
