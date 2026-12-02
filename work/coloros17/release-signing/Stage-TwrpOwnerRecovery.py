#!/usr/bin/env python3
"""Enroll the existing owner OTA certificate in the measured C2 TWRP recovery."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
from typing import NamedTuple
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
SOURCE_SHA = "2a5b989f98f47cad25b455fafcc0e9cedde914771234b4b85821b5c7fc3ca44a"
OWNER_SHA = "98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57"
CAPACITY = 67108864
TRAILER = b"SEANDROIDENFORCE"


class Entry(NamedTuple):
    name: bytes
    start: int
    contents: int
    length: int
    end: int


def align(value, block):
    return (value + block - 1) // block * block


def cpio_entries(data):
    offset = 0
    while offset + 110 <= len(data):
        header = data[offset:offset + 110]
        if header[:6] not in (b"070701", b"070702"):
            raise ValueError("TWRP ramdisk must have valid newc members")
        namesize = int(header[94:102], 16)
        size = int(header[54:62], 16)
        end_name = offset + 110 + namesize
        body = align(end_name, 4)
        end = align(body + size, 4)
        if namesize < 2 or end > len(data) or data[end_name - 1] != 0:
            raise ValueError("Truncated TWRP ramdisk entry")
        name = data[offset + 110:end_name - 1]
        yield Entry(name, offset, body, size, end)
        if name == b"TRAILER!!!":
            if size or any(data[end:]):
                raise ValueError("Unexpected material after the TWRP CPIO trailer")
            return
        offset = end
    raise ValueError("Missing TWRP CPIO trailer")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(tool, *arguments):
    return subprocess.check_output([sys.executable, str(tool), *(str(arg) for arg in arguments)])


def enroll(source, cert, android_tools, output):
    original = source.read_bytes()
    der = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-outform", "DER"])
    if (sha(original), len(original), sha(der)) != (SOURCE_SHA, CAPACITY, OWNER_SHA):
        raise ValueError("The exact previously booted TWRP and owner certificate are required")
    output.mkdir()
    unpack_tool = android_tools / "unpack_bootimg.py"
    pack_tool = android_tools / "mkbootimg.py"
    unpacked = output / "baseline"
    verified = output / "readback"
    args = run(unpack_tool, "--boot_img", source, "--out", unpacked, "--format", "mkbootimg", "-0")
    args = args.decode().rstrip("\0").split("\0")
    baseline = output / "baseline-repacked.img"
    run(pack_tool, *args, "--output", baseline)
    reconstructed = baseline.read_bytes() + TRAILER
    if not original.startswith(reconstructed) or any(original[len(reconstructed):]):
        raise ValueError("AOSP reconstruction did not reproduce the exact TWRP Android image and Samsung trailer")

    old_cpio = gzip.decompress((unpacked / "ramdisk").read_bytes())
    hooks = [entry for entry in cpio_entries(old_cpio)
             if entry.name.removeprefix(b"./") == b"system/bin/postrecoveryboot.sh"]
    hook, = hooks
    hook_data = old_cpio[hook.contents:hook.contents + hook.length]
    if b"automatic boot repacking disabled" not in hook_data or b"magiskboot repack" in hook_data:
        raise ValueError("The exact TWRP no-boot-patch hook is required")

    package = runpy.run_path(str(HERE / "Stage-OwnerRecovery.py"))
    updated, previous, keyring, count = package["enroll"](
        old_cpio, cert.read_bytes(), {"cpio_entries": cpio_entries, "align": align},
    )
    new_ramdisk = output / "owner-ramdisk.gz"
    new_ramdisk.write_bytes(gzip.compress(updated, compresslevel=9, mtime=0))
    args[args.index("--ramdisk") + 1] = str(new_ramdisk)
    raw_path = output / "owner-recovery.raw.img"
    run(pack_tool, *args, "--output", raw_path)
    raw_image = raw_path.read_bytes() + TRAILER
    if len(raw_image) > CAPACITY - 8192:
        raise ValueError("The owner-enabled TWRP image leaves no space for the AVB metadata")
    raw_path.write_bytes(raw_image)
    run(unpack_tool, "--boot_img", raw_path, "--out", verified)
    for name in ("kernel", "dtb", "recovery_dtbo", "second"):
        original_part = unpacked / name
        checked_part = verified / name
        if original_part.exists() != checked_part.exists() or (
                original_part.exists() and original_part.read_bytes() != checked_part.read_bytes()):
            raise ValueError(f"TWRP {name} differs after certificate enrollment")
    if (verified / "ramdisk").read_bytes() != new_ramdisk.read_bytes():
        raise ValueError("The built recovery did not round-trip the owner ramdisk")

    store = output / "owner-recovery.otacerts.zip"
    store.write_bytes(keyring)
    with ZipFile(store) as after:
        if after.read(package["OWNER_NAME"]) != cert.read_bytes():
            raise ValueError("The owner certificate is absent from the rebuilt TWRP trust store")
    result = {
        "model": "SM-G998B", "bootloader": "G998BXXSJHZC2", "recovery": "TWRP 3.7.1_12-Chiclet_v2",
        "source_sha256": SOURCE_SHA, "raw_recovery_sha256": sha(raw_image), "raw_recovery_bytes": len(raw_image),
        "kernel_sha256": sha((verified / "kernel").read_bytes()),
        "previous_trust_store_sha256": sha(previous), "owner_trust_store_sha256": sha(keyring),
        "owner_certificate_sha256_der": OWNER_SHA, "ramdisk_member_count": count,
        "modified_ramdisk_entries": ["system/etc/security/otacerts.zip"],
        "automatic_boot_repacking_disabled": True,
    }
    report = json.dumps(result, indent=2) + "\n"
    (output / "owner-recovery-readback.json").write_text(report)
    print(report, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "certificate", "android_tools", "output"):
        parser.add_argument(arg, type=Path)
    options = parser.parse_args()
    enroll(options.source, options.certificate, options.android_tools, options.output)
