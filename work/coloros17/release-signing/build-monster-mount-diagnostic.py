#!/usr/bin/env python3
"""Create the signed vendor_boot-only MonsterROM my_manifest mount trial and rollback."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile


SIGNING = Path(__file__).resolve().parent
PROJECT = SIGNING.parent
ROW = b"my_manifest /mnt/vendor/my_manifest erofs ro,nosuid,nodev,noexec wait,logical,first_stage_mount,nofail\n"
FSTABS = (b"first_stage_ramdisk/fstab.exynos2100", b"fstab.exynos2100")
DEVICE = "/dev/block/by-name/vendor_boot"
HELPER = "/tmp/p3s-monster-mount-check.sh"


def candidate(original, key, scratch, row=ROW, *, transform=None):
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"
    module = runpy.run_path(str(avbtool))
    avb = module["Avb"]()
    footer = runpy.run_path(str(SIGNING / "sign-owner-boot-footers.py"))
    bootstrapping = runpy.run_path(str(SIGNING / "build-recovery-bootstrap.py"))
    repack = runpy.run_path(str(PROJECT / "boot-log-diagnostic/build-enforcing-orangefox.py"))
    cpio = runpy.run_path(str(SIGNING / "Stage-TwrpOwnerRecovery.py"))["cpio_entries"]
    read = runpy.run_path(str(PROJECT / "overlay-build/inspect-p3s-boot-reference.py"))
    original_footer, header, public, descriptors = footer["read_footer"](original, module)
    if module["RSAPublicKey"](str(key)).encode() != public:
        raise ValueError("Vendor BOOT key differs from the booted MonsterROM signer")
    descriptor, = descriptors
    footer["check_image"](original, "vendor_boot", module, header, public, descriptor)
    raw = original[:original_footer.original_image_size]
    ramdisk = gzip.decompress(read["section"](raw))
    members = list(cpio(ramdisk))
    selected = {item.name: ramdisk[item.contents:item.contents + item.length]
                for item in members if item.name in FSTABS}
    if set(selected) != set(FSTABS) or len(set(selected.values())) != 1:
        raise ValueError("Unexpected MonsterROM first-stage fstab copies")
    current = selected[FSTABS[0]]
    if transform is None:
        if b"my_manifest" in current:
            raise ValueError("MonsterROM already contains the diagnostic mount")
        updated_fstab = current.rstrip(b"\n") + b"\n" + row
    else:
        updated_fstab = transform(current)
    updates = dict.fromkeys(FSTABS, updated_fstab)
    new_cpio = repack["update_ramdisk"](ramdisk, members, updates)
    again = list(cpio(new_cpio))
    if [item.name for item in again] != [item.name for item in members]:
        raise ValueError("Vendor ramdisk entry list changed")
    for before, after in zip(members, again):
        if before.name in updates:
            if new_cpio[after.contents:after.contents + after.length] != updates[before.name]:
                raise ValueError("Modified fstab failed readback")
        elif ramdisk[before.start:before.end] != new_cpio[after.start:after.end]:
            raise ValueError(f"Unrelated vendor ramdisk member changed: {before.name!r}")
    compressed = gzip.compress(new_cpio, compresslevel=9, mtime=0)
    page = struct.unpack_from("<I", raw, 12)[0]
    old_dtb = page + read["aligned"](struct.unpack_from("<I", raw, 24)[0], page)
    new_dtb = page + read["aligned"](len(compressed), page)
    new_header = bytearray(raw[:page])
    struct.pack_into("<I", new_header, 24, len(compressed))
    modified = bytes(new_header) + compressed.ljust(new_dtb - page, b"\0") + raw[old_dtb:]
    if read["section"](modified) != compressed or modified[new_dtb:] != raw[old_dtb:]:
        raise ValueError("Vendor BOOT section readback failed")
    updated_descriptor = module["AvbHashDescriptor"](descriptor.encode())
    updated_descriptor.image_size = len(modified)
    updated_descriptor.digest = hashlib.new(descriptor.hash_algorithm, descriptor.salt + modified).digest()
    vbmeta = bootstrapping["sign_metadata"](avb, header, [updated_descriptor], key)
    signed = bootstrapping["put_footer"](module, modified, vbmeta, len(original))
    footer["check_image"](signed, "vendor_boot", module, header, public, updated_descriptor)
    image = scratch / "vendor_boot.img"
    image.write_bytes(signed)
    verification = subprocess.check_output(["python3", avbtool, "verify_image", "--image", image, "--key", key], text=True)
    if "Successfully verified sha256 hash" not in verification:
        raise ValueError("AOSP avbtool did not verify the updated Vendor BOOT payload")
    return signed


def build(rom, key, output):
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    sha = support["sha"]
    control = support["pinned_control"]()
    with ZipFile(rom) as archive:
        original = archive.read("vendor_boot.img")
    if len(original) != 67108864 or sha(original) != control["vendor_boot"]:
        raise ValueError("Original Vendor BOOT does not match the booted MonsterROM")
    delta, = output.glob("*-my_manifest-install-twrp-owner-signed.zip")
    if sha(delta.read_bytes()) != "6cfe191897feea240413b7c1783ffd99a854feddf775117e3767a7a25cc76fe5":
        raise ValueError("Expected the exact successfully installed my_manifest ZIP")
    with ZipFile(delta) as archive:
        updater = archive.read(support["UPDATER"])
        guard = archive.read("p3s-monster-manifest-delta.sh").decode()
    keys = PROJECT / "owner-signing"
    cert = keys / "package.x509.pem"
    if sha(signing["cert_der"](cert)) != support["OWNER_CERT_SHA"] or sha(updater) != support["UPDATER_SHA"]:
        raise ValueError("Expected the exact owner certificate and tested updater")
    with tempfile.TemporaryDirectory(dir=output) as folder:
        scratch = Path(folder)
        modified = candidate(original, key, scratch)
        products = []
        for action, source, target in (("install", original, modified), ("rollback", modified, original)):
            updated_guard = guard.replace(sha(original), sha(source))
            updated_guard = updated_guard.replace("layout) layout", f'''vendor_boot)
    sync || fail "Vendor BOOT sync failed"
    exact_hash vendor_boot 131072 "{sha(target)}"
    ;;
layout) layout''')
            subprocess.run(["sh", "-n"], input=updated_guard.encode(), check=True)
            script = f'''ui_print("MonsterROM read-only mount diagnostic {action}");
assert(package_extract_file("{Path(HELPER).name}", "{HELPER}"));
run_program("/sbin/sh", "{HELPER}", "check", "delta") == "0" || abort("Current device or layout mismatch");
assert(package_extract_file("vendor_boot.img", "{DEVICE}"));
run_program("/sbin/sh", "{HELPER}", "vendor_boot") == "0" || abort("Vendor BOOT readback failed");
ui_print("P3S_MONSTER_MOUNT_{action.upper()}_VERIFIED");
'''
            path = scratch / f"SM-G998B-Monster-my_manifest-mount-{action}-twrp-owner-signed.zip"
            members = {support["UPDATER"]: updater, support["EDIFY"]: script.encode(),
                       support["CERTIFICATE"]: cert.read_bytes(), Path(HELPER).name: updated_guard.encode(),
                       "vendor_boot.img": target}
            with ZipFile(path, "x", compression=ZIP_DEFLATED) as archive:
                for name, contents in members.items():
                    archive.writestr(name, contents)
            signed = signing["sign_zip"](path, keys / "package.pem", cert)
            digest = support["verify_cms"](path, cert, signed, scratch)
            with ZipFile(path) as archive:
                if archive.testzip() or archive.namelist() != list(members) or any(archive.read(name) != data for name, data in members.items()):
                    raise ValueError("Signed archive contents failed readback")
            receipt = path.with_suffix(".receipt.json")
            receipt.write_text(json.dumps({"action": action, "archive_sha256": digest,
                                           "persistent_write_partitions": ["vendor_boot"],
                                           "source_vendor_boot_sha256": sha(source), "target_vendor_boot_sha256": sha(target),
                                           "mount_path": "/mnt/vendor/my_manifest", "android_boot_verified": False}, indent=2) + "\n")
            products.extend((path, receipt))
        if any((output / path.name).exists() for path in products):
            raise FileExistsError("Mount diagnostic output already exists")
        for path in products:
            path.rename(output / path.name)
            print(output / path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("rom", "key", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    build(args.rom, args.key, args.output)
