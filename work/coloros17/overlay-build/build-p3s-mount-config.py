#!/usr/bin/env python3
"""Prepare p3s mounts for the exact donor and Samsung C2 hardware base."""

import argparse
import difflib
import hashlib
import json
from pathlib import Path


P3S_RAMDISK_FSTAB = "a62f8ee2d4690ea90da7e54a711145111111552545b024567a402b14b2f65932"
COLOROS_INIT_RC = "c1f4e77c76f1ca2b6c9b083e210759c9cd5fc0a7abc0b4aa548c31be691ca18d"
COLOROS_STAGE_TWO = "61ac86a67ff6c008aa3cd72dacf1042b73caeb80a98067be05b5893c8ff75abc"
DONOR_AUX_KEY = "313de220889896ec424dae370821549631af28ec37ae1f2836825a50f58e6b3e"
AUXILIARY = ("my_product", "my_engineering", "my_carrier", "my_region",
             "my_heytap", "my_stock", "my_bigball", "my_manifest")
LOGICAL = ("system", "vendor", "system_ext", "product", "odm", *AUXILIARY)
OVERLAY_TARGETS = ("/product/app", "/product/priv-app", "/product/lib64", "/product/lib",
                   "/product/etc/permissions", "/product/framework")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def records(text):
    result = []
    for line in text.splitlines():
        fields = line.partition("#")[0].split()
        if fields:
            if len(fields) != 5:
                raise ValueError(f"Unexpected fstab row: {line}")
            result.append(fields)
    return result


def logical(record):
    return "logical" in record[4].split(",")


def prepare_first_stage(stock, prior, geometry):
    original_c2 = records(stock.read_text())
    original_prior = records(prior.read_text())
    c2_logical = [row for row in original_c2 if logical(row)]
    prior_logical = [row for row in original_prior if logical(row)]
    if tuple(row[0] for row in c2_logical) != ("system", "vendor", "product", "odm"):
        raise ValueError("Unexpected Samsung C2 logical fstab")
    if tuple(row[0] for row in prior_logical) != ("system", "system_ext", "vendor", "product", "odm"):
        raise ValueError("Unexpected prior p3s logical fstab")
    if {row[2] for row in prior_logical} != {"erofs"} or any(row[0] != row[1][1:] for row in prior_logical):
        raise ValueError("Unexpected file systems or mountpoint aliases in the earlier p3s fstab")
    if geometry["model"] != "SM-G998B" or geometry["p3s_stock"] != "G998BXXSJHZC2":
        raise ValueError("This mount configuration is pinned to the SM-G998B C2 hardware")
    if set(geometry["partition_bytes"]) != set(LOGICAL):
        raise ValueError("The first-stage mount list differs from the measured liblp geometry")

    stock_rows = {row[0]: row for row in c2_logical}
    replacements = []
    for partition in LOGICAL:
        filesystem, options = "erofs", "ro"
        if partition in ("vendor", "odm"):
            filesystem, options = stock_rows[partition][2:4]
            if filesystem != "ext4":
                raise ValueError(f"The exact C2 {partition} image is not ext4")
        replacements.append([partition, f"/{partition}", filesystem, options,
                             "wait,avb=vbmeta_system,logical,first_stage_mount"])

    lines = stock.read_text().splitlines()
    first = next(index for index, line in enumerate(lines)
                 if (row := records(line)) and logical(row[0]))
    last = max(index for index, line in enumerate(lines)
               if (row := records(line)) and logical(row[0]))
    if any(not logical(row) for row in records("\n".join(lines[first:last + 1]))):
        raise ValueError("Samsung logical mount rows are interleaved with physical mount rows")
    note = "# All selected logical images require their descriptors in the signed hybrid vbmeta_system."
    replacement_lines = ["\t".join(row) for row in replacements]
    result = "\n".join(lines[:first] + [note, *replacement_lines] + lines[last + 1:]) + "\n"

    final = records(result)
    if [row for row in final if not logical(row)] != [row for row in original_c2 if not logical(row)]:
        raise ValueError("A physical Samsung mount row was changed")
    if [row for row in final if logical(row)] != replacements:
        raise ValueError("Generated first-stage rows failed readback")
    if any("slotselect" in row[4].split(",") for row in final):
        raise ValueError("The verified p3s layout is non-A/B")
    return result


def prepare_init_patch(init_rc, init_elf, overlay_rows):
    if sha(init_rc) != COLOROS_INIT_RC or sha(init_elf) != COLOROS_STAGE_TWO:
        raise ValueError("The second-stage init inputs are different from donor .203")
    elf = init_elf.read_bytes()
    if not all(marker in elf for marker in (b"mount() failed\0", b"umount() failed\0", b"perform_apex_config\0")):
        raise ValueError("The exact second-stage init mount builtin markers are absent")
    original = init_rc.read_text()
    trigger = "\non early-init\n"
    if original.count(trigger) != 1:
        raise ValueError("Expected one unconditional early-init section")
    rows = records(overlay_rows.read_text())
    if tuple(row[1] for row in rows) != OVERLAY_TARGETS:
        raise ValueError("The tested overlay mount targets have changed")
    actions = ["    # p3s verified ColorOS .203 product overlays"]
    for _, target, fs, flags, stage in rows:
        mount_flags = flags.split(",")
        if fs != "overlay" or stage != "first_stage_mount" or not {"ro", "redirect_dir=nofollow"}.issubset(mount_flags):
            raise ValueError(f"Unsupported overlay fstab row for {target}")
        (lowerdir,) = (item for item in mount_flags if item.startswith("lowerdir="))
        options = "redirect_dir=nofollow,override_creds=off," + lowerdir
        flags = "ro" + (" noatime" if "noatime" in mount_flags else "")
        # init's last argument is the complete filesystem-specific option string.
        actions.append(f"    mount overlay overlay-p3s-coloros {target} {flags} {options}")
    patched = original.replace(trigger, trigger + "\n".join(actions) + "\n", 1)
    path = "system/etc/init/hw/init.rc"
    diff = "".join(difflib.unified_diff(original.splitlines(keepends=True), patched.splitlines(keepends=True),
                                       fromfile=f"a/{path}", tofile=f"b/{path}"))
    return diff, actions


def verify_auxiliary(donor):
    key = donor / "vendor-fstab-references" / "oplus_avb.pubkey"
    if sha(key) != DONOR_AUX_KEY:
        raise ValueError("The original ColorOS auxiliary AVB public key has changed")
    report = json.loads((donor / "aux-avb-verification.json").read_text())
    records_by_partition = {part["partition"]: part for part in report["records"]}
    if set(records_by_partition) != set(AUXILIARY):
        raise ValueError("The donor auxiliary AVB records are incomplete")
    for partition, record in records_by_partition.items():
        if (not record["signature_verified"] or not record["matches_donor_vendored_public_key"]
                or record["embedded_pubkey_sha256"] != DONOR_AUX_KEY):
            raise ValueError(f"Invalid donor AVB signature evidence for {partition}")
    return {"verified_original_key_sha256": DONOR_AUX_KEY, "signed_source_partitions": list(AUXILIARY),
            "candidate_mount_route": "avb=vbmeta_system",
            "requirements": "All thirteen exact final hashtree descriptors in a verified, signed hybrid chain. "
                            "Samsung retained flash components and chained descriptors must still verify.",
            "first_stage_key_path_dependency": None,
            "candidate_bootloader_trust_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    base = args.project
    work = base / "overlay-build"
    prior = work / "p3s-boot-reference" / "vendor_boot.first_stage_ramdisk_fstab.exynos2100"
    prior_alias = work / "p3s-boot-reference" / "vendor_boot.fstab.exynos2100"
    if sha(prior) != P3S_RAMDISK_FSTAB or sha(prior_alias) != P3S_RAMDISK_FSTAB:
        raise ValueError("The two exact prior p3s ramdisk fstab copies do not match")
    stock = base / "stock-build-reference" / "fstab.exynos2100"
    geometry = json.loads((base / "validation" / "super-geometry.json").read_text())
    first_stage = prepare_first_stage(stock, prior, geometry)
    init_rc = work / "coloros-original-init.rc"
    overlay_fstab = work / "p3s-coloros-product-overlays.fstab"
    init_patch, init_actions = prepare_init_patch(init_rc, work / "coloros-init-reference.elf", overlay_fstab)
    avb = verify_auxiliary(base / "firmware" / "donor-eu203")
    receipt = {"p3s_stock": geometry["p3s_stock"], "partitions": geometry["partition_bytes"],
               "stock_fstab_sha256": sha(stock), "prior_ramdisk_fstab_sha256": sha(prior),
               "coloros_init_rc_sha256": sha(init_rc), "coloros_second_stage_init_sha256": COLOROS_STAGE_TWO,
               "geometry_type": "SM-G998B non-A/B stock super",
               "mount_actions": init_actions[1:], "avb": avb}
    args.output.mkdir()
    (args.output / "fstab.exynos2100").write_text(first_stage)
    (args.output / "coloros-p3s-init-product-overlays.patch").write_text(init_patch)
    (args.output / "mount-config-report.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"Produced {len(LOGICAL)} signed-chain first-stage rows and {len(init_actions) - 1} early-init overlays.")


if __name__ == "__main__":
    main()
