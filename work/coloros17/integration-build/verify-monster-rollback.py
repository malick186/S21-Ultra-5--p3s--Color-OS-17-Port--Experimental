#!/usr/bin/env python3
"""Match a read-only MonsterROM snapshot against the running handset's measurements."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from zipfile import ZipFile


SUPER_SIZE = 11744051200


def reconstruct(snapshot, readback, metadata, layout, system, vendor, product, odm_zip, manifest, engineering):
    """Rebuild the measured logical partitions using the captured super header."""
    expected_layout = json.loads(layout.read_bytes())
    extents = dict(expected_layout["retained_extents"], my_engineering=expected_layout["donor_extent"])
    sources = {"system": system, "vendor": vendor, "product": product,
               "my_manifest": manifest, "my_engineering": engineering}
    live_prefix = snapshot / "super.img.partial"
    destination = snapshot / "super.img"
    pending = snapshot / "super.reconstructed.pending"
    if destination.exists():
        raise FileExistsError(destination)
    header_size = min(start for start, _ in extents.values()) * 512
    with live_prefix.open("rb") as stream:
        header = stream.read(header_size)
    if len(header) != header_size:
        raise ValueError("The raw transfer did not capture the complete metadata area")
    with ZipFile(odm_zip) as archive:
        blocks = extents["odm"][1] // 8
        expected_transfer = [b"4", str(blocks).encode(), b"0", b"0", f"new 2,0,{blocks}".encode()]
        if (archive.read("odm.transfer.list").splitlines() != expected_transfer or archive.read("odm.patch.dat")):
            raise ValueError("ODM package does not encode a complete source image")
        odm = subprocess.check_output(["brotli", "-d", "-c"], input=archive.read("odm.new.dat.br"))
    if len(odm) != extents["odm"][1] * 512:
        raise ValueError("ODM source image size differs from the live extent")
    with pending.open("xb") as image:
        image.truncate(SUPER_SIZE)
        image.write(header)
        for name, (start, sectors) in extents.items():
            image.seek(start * 512)
            if name == "odm":
                image.write(odm)
            else:
                with sources[name].open("rb") as source:
                    if sources[name].stat().st_size != sectors * 512:
                        raise ValueError(f"Source image size differs from the live extent for {name}")
                    shutil.copyfileobj(source, image, length=8 * 1024 * 1024)
    result = verify(snapshot, readback, metadata, layout, super_image=pending)
    pending.rename(destination)
    result["super"]["origin"] = "captured handset header and hash-matched active images; unused extents are zeroed"
    return result


def verify(snapshot, readback, metadata, layout, *, super_image=None):
    lines = readback.read_text().splitlines()
    if lines[:6] != ["SM-G998B", "G998BXXSJHZC2", "S942BXXU5CZJJ", "1", "Enforcing", "RUNNING_UNLOCKED"]:
        raise ValueError("Unexpected model, baseline firmware, or Android runtime state")
    hashes = {}
    for line in lines:
        match = re.fullmatch(r"([a-f0-9]{64})\s+/dev/block/(?:by-name|mapper)/([a-z_]+)", line)
        if match:
            digest, name = match.groups()
            if hashes.setdefault(name, digest) != digest:
                raise ValueError(f"Conflicting handset hashes for {name}")
    physical = ("boot", "vendor_boot", "dtbo", "vbmeta", "vbmeta_system", "recovery")
    partitions = {}
    for name in physical:
        image = snapshot / f"{name}.img"
        with image.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != hashes[name]:
            raise ValueError(f"Snapshot differs from handset readback for {name}")
        partitions[name] = {"bytes": image.stat().st_size, "sha256": digest}

    expected_layout = json.loads(layout.read_bytes())
    expected_extents = dict(expected_layout["retained_extents"], my_engineering=expected_layout["donor_extent"])
    live_extents = {}
    for line in lines:
        match = re.fullmatch(r"super: (\d+) \.\. (\d+): ([a-z_]+) \((\d+) sectors\)", line)
        if match:
            start, end, name, sectors = match.groups()
            if int(end) - int(start) != int(sectors):
                raise ValueError(f"Inconsistent sector count for {name}")
            live_extents[name] = [int(start), int(sectors)]
    if live_extents != expected_extents:
        raise ValueError("Handset logical extents differ from the measured six-partition layout")

    super_image = super_image or snapshot / "super.img"
    super_size = super_image.stat().st_size
    if super_size != SUPER_SIZE or f"  Size: {super_size} bytes" not in lines:
        raise ValueError("Unexpected physical super capacity")
    metadata_bytes = metadata.read_bytes()
    if hashlib.sha256(metadata_bytes).hexdigest() != expected_layout["after_metadata_sha256"]:
        raise ValueError("Unexpected reference metadata hash")
    geometry, slot_zero = metadata_bytes[:4096], metadata_bytes[4096:]
    with super_image.open("rb") as stream:
        for page, expected in ((1, geometry), (2, geometry), (3, slot_zero), (35, slot_zero)):
            stream.seek(page * 4096)
            if stream.read(len(expected)) != expected:
                raise ValueError(f"Snapshot geometry or slot-zero metadata mismatch at page {page}")
        for name, (start, sectors) in live_extents.items():
            remaining = size = sectors * 512
            stream.seek(start * 512)
            digest = hashlib.sha256()
            while remaining:
                chunk = stream.read(min(8 * 1024 * 1024, remaining))
                if not chunk:
                    raise ValueError(f"Incomplete snapshot extent for {name}")
                digest.update(chunk)
                remaining -= len(chunk)
            if digest.hexdigest() != hashes[name]:
                raise ValueError(f"Snapshot differs from handset readback for {name}")
            partitions[name] = {"bytes": size, "sha256": digest.hexdigest(), "first_sector": start}
        stream.seek(0)
        super_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"model": lines[0], "bootloader": lines[1], "android_build": lines[2],
            "selinux": lines[4], "super": {"bytes": super_size, "sha256": super_sha},
            "slot_zero_metadata_sha256": expected_layout["after_metadata_sha256"],
            "partitions": partitions, "userdata_included": False, "restore_tested_on_phone": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("snapshot", "readback", "metadata", "layout"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--reconstruct", type=Path, nargs=6,
                        metavar=("SYSTEM", "VENDOR", "PRODUCT", "ODM_ZIP", "MANIFEST", "ENGINEERING"))
    args = parser.parse_args()
    inputs = (args.snapshot, args.readback, args.metadata, args.layout)
    result = reconstruct(*inputs, *args.reconstruct) if args.reconstruct else verify(*inputs)
    print(json.dumps(result, indent=2))
