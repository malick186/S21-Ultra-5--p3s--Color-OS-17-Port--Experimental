#!/usr/bin/env python3
"""Stage and owner-sign the verified RC9 A2DP control callback correction."""

import argparse
import json
from pathlib import Path
import runpy
import shutil
import struct
import sys
import tempfile


HERE = Path(__file__).resolve().parent
SDK = runpy.run_path(str(HERE / "stage-sdk-full-system.py"))
TOOLS = runpy.run_path(str(HERE / "stage-rc7-system.py"))
ODM = runpy.run_path(str(HERE / "build-rc9-a2dp-fmq-odm.py"))
PACKAGE = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
PATH = "/system/lib64/libbluetooth_jni.so"
SOURCE = "3403c20071123a8540ebe2be06247d263f1c71984fc8542e1115cf198230f29d"
QUEUE_ODM = "cb667ef5df5e468ee45e710362e974d170635b5c9f7c9dc9215353f8643a2727"
OLD_LIBRARY = "44f650d4eeffa9151445c4608dc4a52e60b4930de6660cd1c666e83999757117"
NEW_LIBRARY = "d8dea24e039c97198978caa33962e187a886a2f14894b562145fba744a6946c5"
CALLBACK_OBJECT = 0x108C280
DEFAULT_VTABLE = 0x104CC98
STREAM_VTABLE = 0x104CCE8
LABEL = "a2dp-control"
MOUNTS = "system|system_root|system_ext|tmp/system|mnt/system"


def build(source, callback, odm, updater, output):
    if output.exists() or not output.parent.is_dir():
        raise ValueError("Choose a new output directory with an existing parent")
    read, digest = (TOOLS[name] for name in ("read", "hash_file"))
    core, total = (TOOLS[name] for name in ("CORE_BYTES", "IMAGE_BYTES"))
    if source.stat().st_size != total or digest(source) != SOURCE or digest(odm) != QUEUE_ODM:
        raise ValueError("The System baseline or Bluetooth queue ODM does not match its verified image")

    erofs = TOOLS["EROFS"]
    dump = erofs / "dump.erofs"
    original = read(dump, "--cat", f"--path={PATH}", source)
    replacement = callback.read_bytes()
    before, after = (struct.pack("<Q", value) for value in (DEFAULT_VTABLE, STREAM_VTABLE))
    end = CALLBACK_OBJECT + len(before)
    if digest(callback) != NEW_LIBRARY or TOOLS["digest"](original) != OLD_LIBRARY:
        raise ValueError("The installed or revised Bluetooth library differs from the audited binary")
    if (original[CALLBACK_OBJECT:end] != before or replacement != original[:CALLBACK_OBJECT] + after + original[end:]
            or sum(old != new for old, new in zip(before, after, strict=True)) != 1):
        raise ValueError("The Bluetooth library must change exactly the single verified callback-table byte")
    contents = read(dump, "--ls", "--path=/system/lib64", source)
    if b"libbluetooth_jni.so.fsv_meta" in contents:
        raise ValueError("Unexpected file-verity metadata for the Bluetooth library")
    extent_report = read(dump, "-e", f"--path={PATH}", source)
    extents = [tuple(map(int, row)) for row in TOOLS["EXTENTS"].findall(extent_report)]
    cluster, = [row for row in extents if row[1] <= CALLBACK_OBJECT and end <= row[2]]
    start, finish = cluster[4:6]
    if any(row != cluster and row[4] < finish and start < row[5] for row in extents):
        raise ValueError("The Bluetooth callback span shares physical blocks with another extent")

    avb_path = TOOLS["AVB"]
    avb = runpy.run_path(str(avb_path))
    make_tail = runpy.run_path(str(HERE / "avb-components.py"))["make_hashtree_tail"]
    with tempfile.TemporaryDirectory(prefix="rc9-a2dp-control-", dir="/var/tmp") as work:
        scratch = Path(work)
        image = scratch / "system.img"
        with source.open("rb") as baseline, image.open("xb") as staged:
            for offset in range(0, core, 4 << 20):
                staged.write(baseline.read(min(4 << 20, core - offset)))
            original_tail = baseline.read()
        SDK["replace_cluster"](source, image, original, replacement, cluster)
        if (read(dump, "--cat", f"--path={PATH}", image) != replacement
                or read(dump, "-e", f"--path={PATH}", image) != extent_report):
            raise ValueError("EROFS extraction or the Bluetooth inode/extent metadata differs after staging")
        with source.open("rb") as baseline, image.open("rb") as staged:
            for position in range(0, core, 4 << 20):
                size = min(4 << 20, core - position)
                old, new = baseline.read(size), staged.read(size)
                if old == new:
                    continue
                low, high = max(0, start - position), min(size, finish - position)
                if low >= high or old[:low] != new[:low] or old[high:] != new[high:]:
                    raise ValueError("System data or xattrs changed outside the approved Bluetooth extent")

        footer = avb["AvbFooter"](original_tail[-64:])
        offset = footer.vbmeta_offset - core
        blob = original_tail[offset:offset + footer.vbmeta_size]
        header = avb["AvbVBMetaHeader"](blob[:256])
        offset = header.SIZE + header.authentication_data_block_size + header.descriptors_offset
        descriptor, = avb["parse_descriptors"](blob[offset:offset + header.descriptors_size])
        _, _, expected = make_tail(avb, avb["Avb"](), source, "system", descriptor.salt)
        updated, size, tail = make_tail(avb, avb["Avb"](), image, "system", descriptor.salt)
        if expected != original_tail or len(tail) != len(original_tail) or size != core:
            raise ValueError("The original System AVB tail cannot be reproduced without a change in geometry")
        if updated.root_digest == descriptor.root_digest:
            raise ValueError("Expected a new System AVB digest after the callback change")
        with image.open("ab") as staged:
            staged.write(tail)
        read(sys.executable, avb_path, "verify_image", "--image", image)
        read(erofs / "fsck.erofs", "--extract", image)
        h264 = ODM["CAMERA"]["H264"]
        h264["check_footers"](source, image, "system", core)

        def validate_delta(ranges, _positions, block):
            h264["verify_ranges"](ranges, block, core, total)
            allowed = set(range(start // block, (finish + block - 1) // block))
            filesystem_blocks = {index for low, high in ranges for index in range(low, min(high, core // block))}
            if not filesystem_blocks or filesystem_blocks - allowed:
                raise ValueError("Recovery delta touches an unrelated System filesystem block")

        companions = {key: value for key, value in ODM["COMPANIONS"].items() if key != "system"}
        companions["odm"] = QUEUE_ODM
        physical = ODM["CAMERA"]["PHYSICAL_COMPANIONS"]

        def guard(before_hash, after_hash):
            return ODM["PROFILE"]["guard"](
                before_hash, after_hash, total, companions, partition="system", mount_pattern=MOUNTS,
                description="RC9 A2DP control", physical_companions=physical,
            )

        digest_out = digest(image)
        signed = scratch / "verified"
        signed.mkdir()
        PACKAGE["build_pair"](
            updater, source, image, signed, partition="system", label=LABEL, mount_pattern=MOUNTS,
            expected_hashes=(SOURCE, digest_out), image_bytes=total, validate_delta=validate_delta,
            guard_factory=guard, companion_hashes=companions, include_preflight=True, reproducible=True,
        )
        image.rename(signed / image.name)
        receipt = {
            "model": "SM-G998B", "source_system_sha256": SOURCE, "system_sha256": digest_out,
            "image_bytes": total, "file": PATH, "before_library_sha256": OLD_LIBRARY,
            "after_library_sha256": NEW_LIBRARY, "changed_library_byte_offset": CALLBACK_OBJECT,
            "changed_erofs_extent": cluster, "xattrs_and_inode_metadata_preserved": True,
            "erofs_check_passed": True, "standalone_hashtree_verified": True,
            "required_companion_sha256": companions, "required_physical_sha256": physical,
            "install_order": ["Bluetooth queue ODM", "Bluetooth control System"],
            "rollback_order": ["Bluetooth control System", "Bluetooth queue ODM"],
            "handset_execution_verified": False,
        }
        (signed / "system-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        with tempfile.TemporaryDirectory(prefix="rc9-a2dp-control-publish-", dir=output.parent) as folder:
            publication = Path(folder) / "verified"
            shutil.copytree(signed, publication)
            if digest(publication / "system.img") != digest_out:
                raise ValueError("Published System image failed an independent readback")
            publication.rename(output)
        print(json.dumps(receipt, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "callback", "odm", "updater", "output"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    build(**vars(parser.parse_args()))
