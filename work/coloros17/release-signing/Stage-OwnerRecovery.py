#!/usr/bin/env python3
"""Enroll the owner OTA certificate in the exact retained OrangeFox p3s image."""

import argparse
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


SOURCE_SHA = "f7db9c5ea87f089dd9dd878e1a3300c3360c9498250e511ea566d516f1e6afa9"
STORE = b"system/etc/security/otacerts.zip"
OWNER_NAME = "p3s-owner.x509.pem"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def enroll(ramdisk, certificate, recipe):
    parts = list(recipe["cpio_entries"](ramdisk))
    matches = [part for part in parts if part.name.removeprefix(b"./") == STORE]
    if len(matches) != 1:
        raise ValueError("The reference ramdisk has no unique recovery certificate store")
    member, = matches
    mode = int(ramdisk[member.start + 14:member.start + 22], 16)
    if mode & 0o170000 != 0o100000:
        raise ValueError("The reference certificate store is not a regular file")
    original = ramdisk[member.contents:member.contents + member.length]
    zipped = BytesIO()
    with ZipFile(BytesIO(original)) as before, ZipFile(zipped, "w") as after:
        infos = before.infolist()
        if len(infos) != 2 or set(before.namelist()) != {"testkey.x509.pem", "lineage.x509.pem"}:
            raise ValueError("Unexpected trust keys in the exact OrangeFox baseline")
        for entry in infos:
            after.writestr(entry, before.read(entry))
        owner = ZipInfo(OWNER_NAME)
        owner.compress_type = ZIP_DEFLATED
        owner.external_attr = 0o100644 << 16
        after.writestr(owner, certificate)
    new_store = zipped.getvalue()
    with ZipFile(BytesIO(new_store)) as after:
        if after.testzip() is not None or after.read(OWNER_NAME) != certificate:
            raise ValueError("The new owner certificate failed ZIP readback")
    header = bytearray(ramdisk[member.start:member.contents])
    header[54:62] = f"{len(new_store):08x}".encode("ascii")
    if header[:6] == b"070702":
        header[102:110] = f"{sum(new_store) & 0xffffffff:08x}".encode("ascii")
    align = recipe["align"]
    update = bytes(header) + new_store
    update = update.ljust(align(len(update), 4), b"\0")
    result = ramdisk[:member.start] + update + ramdisk[member.end:parts[-1].end]
    result = result.ljust(align(len(result), 512), b"\0")
    checked = list(recipe["cpio_entries"](result))
    if [entry.name for entry in checked] != [entry.name for entry in parts]:
        raise ValueError("The recovery ramdisk file list changed")
    for previous, current in zip(parts, checked):
        if previous != member and ramdisk[previous.start:previous.end] != result[current.start:current.end]:
            raise ValueError(f"Unrelated recovery file changed: {previous.name!r}")
    return result, original, new_store, len(parts) - 1


def write_image(project, source, certificate, recipe_path, out):
    source_image = source.read_bytes()
    if sha256(source_image) != SOURCE_SHA:
        raise ValueError("Expected the checksum-pinned OrangeFox R13 p3s image")
    recipe = runpy.run_path(str(recipe_path))
    tools = runpy.run_path(str(project / "release-signing" / "inspect-trust.py"))
    trust = runpy.run_path(str(project / "release-signing" / "inspect-recovery-trust.py"))
    pub = certificate.read_bytes()
    identity = trust["signer_identity"](pub, tools["tool"])
    old_header, payloads = recipe["split_image"](source_image)
    ramdisk = gzip.decompress(payloads[1])
    updated, previous_store, owner_store, count = enroll(ramdisk, pub, recipe)
    payloads[1] = gzip.compress(updated, compresslevel=9, mtime=0)
    page = recipe["BOOT_PAGE"]
    align = recipe["align"]
    header = bytearray(old_header)
    struct.pack_into("<I", header, 16, len(payloads[1]))
    struct.pack_into("<Q", header, 1636, page + sum(align(len(part), page) for part in payloads[:3]))
    header[576:608] = recipe["boot_id"](payloads)
    android_image = bytes(header) + b"".join(
        part.ljust(align(len(part), page), b"\0") for part in payloads
    )
    for_odin = android_image + recipe["SAMSUNG_FOOTER"]
    new_header, checked = recipe["split_image"](for_odin)
    if checked != payloads or gzip.decompress(checked[1]) != updated:
        raise ValueError("Android boot header v2 and ramdisk failed verified readback")
    reference = runpy.run_path(str(project / "overlay-build" / "inspect-p3s-boot-reference.py"))
    parsed = trust["inspect_bytes"]("owner-recovery.raw.img", for_odin, reference, tools["tool"])
    all_keys = [entry for store in parsed["public_trust_files"] for entry in store["keys"]]
    keys = {entry["ring_member"]: entry["der_certificate_sha256"] for entry in all_keys}
    if keys.get(OWNER_NAME) != identity["der_certificate_sha256"] or len(keys) != 3:
        raise ValueError("The recovery trust receipt does not contain the new key and both original identities")
    out.mkdir()
    (out / "owner-recovery.raw.img").write_bytes(for_odin)
    with ZipFile(BytesIO(owner_store)) as keyring:
        assert keyring.read(OWNER_NAME) == pub
    (out / "owner-recovery.otacerts.zip").write_bytes(owner_store)
    for name, mode, value in reference["entries"](updated):
        if name in ("sbin/recovery", "system/bin/recovery") and mode & 0o170000 == 0o100000:
            (out / "recovery.elf").write_bytes(value)
            break
    result = {
        "source_sha256": SOURCE_SHA,
        "raw_samsung_recovery_sha256": sha256(for_odin),
        "android_boot_bytes": len(android_image),
        "raw_samsung_recovery_bytes": len(for_odin),
        "boot_header_version": 2,
        "kernel_sha256": sha256(checked[0]),
        "recovery_dtbo_sha256": sha256(checked[3]),
        "dtb_sha256": sha256(checked[4]),
        "boot_id": new_header[576:608].hex(),
        "ramdisk_entries": count,
        "modified_ramdisk_entries": [STORE.decode()],
        "previous_trust_store_sha256": sha256(previous_store),
        "owner_trust_store_sha256": sha256(owner_store),
        "certificate_sha256": keys,
        "scope": "Host readback of the staged recovery trust store.",
    }
    (out / "owner-recovery-readback.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("source_recovery", type=Path)
    parser.add_argument("owner_public_certificate", type=Path)
    parser.add_argument("reference_recipe", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    write_image(args.project, args.source_recovery, args.owner_public_certificate,
                args.reference_recipe, args.output)


if __name__ == "__main__":
    main()
