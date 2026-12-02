#!/usr/bin/env python3
"""Audit boot-container deltas against the exact p3s control that reached Android."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tarfile
from zipfile import ZipFile


PARTITIONS = ("boot", "vendor_boot", "dtbo", "vbmeta", "vbmeta_system")


def sha(value):
    return hashlib.sha256(value).hexdigest()


def count_nonzero(data):
    return len(data) - data.count(0)


def read_container(data, avb, name):
    footer = avb["AvbFooter"](data[-64:]) if data[-64:-60] == b"AVBf" else None
    offset = footer.vbmeta_offset if footer else 0
    meta = data[offset:offset + footer.vbmeta_size] if footer else data
    header = avb["AvbVBMetaHeader"](meta[:256])
    aux = header.SIZE + header.authentication_data_block_size
    core = meta[:aux + header.auxiliary_data_block_size]
    properties = avb["parse_descriptors"](
        core[aux + header.descriptors_offset:aux + header.descriptors_offset + header.descriptors_size]
    )
    end = footer.original_image_size if footer else None
    signer = core[aux + header.public_key_offset:aux + header.public_key_offset + header.public_key_size]
    result = {
        "partition_bytes": len(data),
        "partition_sha256": sha(data),
        "required_libavb": f"{header.required_libavb_version_major}.{header.required_libavb_version_minor}",
        "algorithm_type": header.algorithm_type,
        "flags": header.flags,
        "rollback_index": header.rollback_index,
        "release_string": header.release_string,
        "inside_avb_core_sha256": sha(core),
        "key_sha256": sha(signer) if signer else None,
        "authenticated_signature_verified": bool(header.algorithm_type and avb["verify_vbmeta_signature"](header, core)),
    }
    if footer:
        item, = (item for item in properties if isinstance(item, avb["AvbHashDescriptor"])
                 and item.partition_name == name)
        result["footer"] = {
            "version": f"{footer.version_major}.{footer.version_minor}",
            "original_image_bytes": end,
            "signed_hash_bytes": item.image_size,
            "signed_raw_hash_verified": hashlib.new(item.hash_algorithm, item.salt + data[:item.image_size]).digest()
            == item.digest,
            "embedded_vbmeta_offset": offset,
            "embedded_vbmeta_bytes": footer.vbmeta_size,
            "raw_to_avb_padding_bytes": offset - end,
            "raw_to_avb_nonzero_bytes": count_nonzero(data[end:offset]),
            "avb_to_footer_nonzero_bytes": count_nonzero(data[offset + footer.vbmeta_size:-64]),
            "footer_bytes_hex": data[-64:].hex(),
        }
    else:
        suffix = data[len(core):]
        result.update(core_bytes=len(core), outer_suffix_bytes=len(suffix),
                      outer_suffix_nonzero_bytes=count_nonzero(suffix))
    return result


def compare_dtbo(control, failed, comparisons, dtbo, plan):
    a, old = dtbo["table"](control)
    b, new = dtbo["table"](failed)
    total = a["table_data_bytes"]
    if total != b["table_data_bytes"] or a["version"] != b["version"]:
        raise ValueError("The Android DTBO container header changed")
    fields = plan["FIELDS"]
    rows = []
    for number, (left, right) in enumerate(zip(old, new, strict=True)):
        original = dtbo["properties"](left, offsets=True)
        changed = dtbo["properties"](right, offsets=True)
        edits = {key for key in original.keys() | changed.keys() if original.get(key) != changed.get(key)}
        if not edits <= fields.keys() or len(left) != len(right):
            raise ValueError(f"Unexpected FDT structural/property changes in entry {number}")
        restored = bytearray(right)
        for key in edits:
            offset, before = original[key]
            restored[offset:offset + len(before)] = before
        if restored != left:
            raise ValueError(f"Unexpected FDT raw-byte modifications in entry {number}")
        rows.append({"entry": number, "bytes": len(left), "modified_value_bytes": sum(
            a != b for a, b in zip(left, right, strict=True)), "allowed_property_edits": sorted(
                [list(key) for key in edits])})
    size, start = struct.unpack_from(">2I", control, struct.unpack_from(">I", control, 20)[0])
    header_same = control[:start] == failed[:start]
    if not header_same or size != len(old[0]):
        raise ValueError("DTBO entry table, header or alignment before its first blob changed")
    base = comparisons["dtbo"]["booted_control"]["footer"]
    bad = comparisons["dtbo"]["failed_owner"]["footer"]
    return {
        "container_header_and_entries_bytes_identical": header_same,
        "table_version": a["version"],
        "table_declared_bytes": total,
        "table_page_bytes": a["table_page_bytes"],
        "overlay_count": len(rows),
        "actual_modified_table_bytes": sum(a != b for a, b in zip(control[:total], failed[:total], strict=True)),
        "fdt_property_edits": rows,
        "booted_control_signed_length_equals_declared_table": base["signed_hash_bytes"] == total,
        "failed_owner_signed_bytes_beyond_declared_table": bad["signed_hash_bytes"] - total,
        "metadata_offsets_equal": base["embedded_vbmeta_offset"] == bad["embedded_vbmeta_offset"],
        "failed_overhang_all_zero": not any(failed[total:bad["signed_hash_bytes"]]),
    }


def compare_android_boot(control, failed, reference, name):
    old_ramdisk = reference["section"](control)
    new_ramdisk = reference["section"](failed)
    page = 4096 if name == "boot" else struct.unpack_from("<I", control, 12)[0]
    header_edits = [offset for offset, (before, after) in enumerate(zip(control[:page], failed[:page], strict=True))
                    if before != after]
    common = {"exact_footer_bytes_identical": control[-64:] == failed[-64:],
              "header_page_bytes": page, "header_changed_byte_offsets": header_edits,
              "serialized_ramdisk_bytes": [len(old_ramdisk), len(new_ramdisk)],
              "ramdisk_bytes_identical": old_ramdisk == new_ramdisk}
    if name == "boot":
        length = struct.unpack_from("<I", control, 8)[0]
        old_kernel, new_kernel = (image[page:page + length] for image in (control, failed))
        common.update(kernel_bytes=length, kernel_sha256_before=sha(old_kernel), kernel_sha256_after=sha(new_kernel),
                      arm64_image_header_identical=old_kernel[:64] == new_kernel[:64])
        return common
    archive = [reference["uncompressed"](ramdisk)[1] for ramdisk in (old_ramdisk, new_ramdisk)]
    original, replacement = ({name: (mode, sha(data)) for name, mode, data in reference["entries"](value)}
                             for value in archive)
    dtb_bytes = struct.unpack_from("<I", control, 2100)[0]
    align = reference["aligned"]
    dtb_start = [page + align(len(ramdisk), page) for ramdisk in [old_ramdisk, new_ramdisk]]
    left, right = [image[start:start + dtb_bytes] for image, start in zip((control, failed), dtb_start, strict=True)]
    common.update(vendor_dtb_bytes=dtb_bytes, vendor_dtb_offset=dtb_start, vendor_dtb_bytes_identical=left == right,
                  changed_ramdisk_members=sorted(name for name in original.keys() | replacement.keys()
                                                if original.get(name) != replacement.get(name)))
    return common


def audit(project, archive_path, evidence_path, avbtool):
    avb = runpy.run_path(str(avbtool))
    release = project / "release-signing"
    dtbo = runpy.run_path(str(release / "compare-dtbo.py"))
    plan = runpy.run_path(str(release / "match-dtbo-to-kernel.py"))
    stock, = (project / "firmware/stock/verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    live_archive = project.parent.parent / "outputs/SM-G998B-ColorOS-17-live-flash-verification.json"
    failed = json.loads(live_archive.read_text(encoding="utf-8-sig"))["physical_partitions"]
    evidence = evidence_path.read_text(encoding="utf-8-sig")
    measured = dict((name, digest) for digest, name in re.findall(
        r"(?m)^([0-9a-f]{64})  /dev/block/by-name/([a-z_]+)\s*$", evidence))
    if set(measured) != set(PARTITIONS) or not all(line in evidence for line in (
            "Board SM-G998B", "Boot complete 1", "Android CE available true", "SELinux Enforcing")):
        raise ValueError("The prior Android device control did not record exact boot state and partition hashes")
    comparisons = {}
    geometry = {}
    reference = runpy.run_path(str(project / "overlay-build/inspect-p3s-boot-reference.py"))
    with ZipFile(archive_path) as control, tarfile.open(stock) as oem:
        for name in PARTITIONS:
            entry = f"{name}.img"
            source = control.read(entry)
            failed_bytes = (release / "owner-rom-avb" / entry).read_bytes()
            if sha(source) != measured[name] or sha(failed_bytes) != failed[name]["actual"]:
                raise ValueError(f"Unverified on-device source bytes for {name}")
            vendor = subprocess.check_output(["lz4", "-dc"], input=oem.extractfile(entry + ".lz4").read())
            comparisons[name] = {lane: read_container(data, avb, name) for lane, data in (
                ("stock_c2", vendor), ("booted_control", source), ("failed_owner", failed_bytes))}
            if name in ("boot", "vendor_boot"):
                geometry[name] = compare_android_boot(source, failed_bytes, reference, name)
        field_deltas = compare_dtbo(control.read("dtbo.img"), (release / "owner-rom-avb/dtbo.img").read_bytes(),
                                    comparisons, dtbo, plan)
    return {"scope": "Offline exact compatibility deltas. Only the historical control has booted Android.",
            "booted_control_matches_direct_hardware_receipt": True, "partitions": comparisons,
            "boot_container_geometry": geometry, "dtbo_causality": field_deltas}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("project", "control_zip", "booted_readback", "avbtool", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    report = audit(args.project, args.control_zip, args.booted_readback, args.avbtool)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print("Verified five on-device image pairs and eight DTBO property-only deltas.")


if __name__ == "__main__":
    main()
