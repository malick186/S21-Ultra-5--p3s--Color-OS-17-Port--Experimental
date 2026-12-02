#!/usr/bin/env python3
"""Generate sparse, guarded System install and rollback ZIPs for the root mountpoint trial."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile


SIGNING = Path(__file__).resolve().parent
BLOCK = 4096
SYSTEM_BYTES = 6702845952
VENDOR_BOOT = "be403efc692669af32334afbeff06875c0300ce9723b22545039053ea72f1796"
TMP_HELPER = "/tmp/p3s-monster-system-root.sh"
ABSOLUTE_VENDOR_BOOT = "d65996bf4dd978174d7600487703bd3305c9943299b1db80345d92cd57e174b3"


def hash_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def compare(original, candidate, scratch, *, image_bytes=SYSTEM_BYTES):
    ranges = []
    offset = 0
    left_hash, right_hash = hashlib.sha256(), hashlib.sha256()
    old_data, new_data = scratch / "old.bin", scratch / "new.bin"
    with original.open("rb") as left, candidate.open("rb") as right, old_data.open("xb") as old, new_data.open("xb") as new:
        while a := left.read(4 << 20):
            b = right.read(len(a))
            if len(a) != len(b) or len(a) % BLOCK:
                raise ValueError("Source and candidate System geometry differ")
            left_hash.update(a)
            right_hash.update(b)
            if a != b:
                for start in range(0, len(a), BLOCK):
                    p, q = a[start:start + BLOCK], b[start:start + BLOCK]
                    if p != q:
                        index = (offset + start) // BLOCK
                        if ranges and ranges[-1][1] == index:
                            ranges[-1][1] += 1
                        else:
                            ranges.append([index, index + 1])
                        old.write(p)
                        new.write(q)
            offset += len(a)
        if right.read(1) or offset != image_bytes or not ranges:
            raise ValueError("Unexpected System image size or empty difference")
    return ranges, (old_data, new_data), (left_hash.hexdigest(), right_hash.hexdigest())


def compressed_transfer(ranges, file, scratch):
    blocks = sum(end - start for start, end in ranges)
    if file.stat().st_size != blocks * BLOCK:
        raise ValueError("Sparse transfer size differs from the changed sectors")
    # Recovery accepts multiple new commands. Limit line length for its parser.
    operations = []
    for start in range(0, len(ranges), 32):
        subset = ranges[start:start + 32]
        coordinates = [str(value) for bounds in subset for value in bounds]
        operations.append("new " + ",".join([str(len(coordinates)), *coordinates]))
    listing = "\n".join(["4", str(blocks), "0", "0", *operations]) + "\n"
    compressed = scratch / "system.new.dat.br"
    with compressed.open("wb") as stream:
        subprocess.run(["brotli", "-q", "3", "-c", file], stdout=stream, check=True)
    with subprocess.Popen(["brotli", "-d", "-c", compressed], stdout=subprocess.PIPE) as process:
        restored = hashlib.file_digest(process.stdout, "sha256").hexdigest()
        if process.wait() or restored != hash_file(file):
            raise ValueError("Sparse transfer failed Brotli round-trip verification")
    return listing, compressed, blocks


def mount_archives(outputs, scratch, system_hash, updater, guard, support, signer, keys, cert, engineering_image):
    if engineering_image:
        baseline = (outputs / "absolute-mount-vendor-boot.img").read_bytes()
        absolute = engineering_image.read_bytes()
        source_hash = ABSOLUTE_VENDOR_BOOT
        target_hash = json.loads(engineering_image.with_suffix(".receipt.json").read_text())["sha256"]
        volume = "my_engineering"
    else:
        previous, = outputs.glob("*-my_manifest-mount-install-twrp-owner-signed.zip")
        with ZipFile(previous) as archive:
            baseline = archive.read("vendor_boot.img")
        absolute = (outputs / "absolute-mount-vendor-boot.img").read_bytes()
        source_hash, target_hash, volume = VENDOR_BOOT, ABSOLUTE_VENDOR_BOOT, "my_manifest"
    sha = support["sha"]
    if ((len(baseline), len(absolute)) != (67108864, 67108864) or
            (sha(baseline), sha(absolute)) != (source_hash, target_hash)):
        raise ValueError("Unexpected source or absolute-mount Vendor BOOT image")
    products = []
    for action, source, target in (("install", baseline, absolute), ("rollback", absolute, baseline)):
        setup = guard.replace(source_hash, sha(source)).replace("layout) layout", f'''vendor_boot)
    sync || fail "Vendor BOOT sync failed"
    exact_hash vendor_boot 131072 "{sha(target)}"
    ;;
layout) layout''')
        subprocess.run(["sh", "-n"], input=setup.encode(), check=True)
        script = f'''ui_print("MonsterROM absolute {volume} mount {action}");
assert(package_extract_file("{Path(TMP_HELPER).name}", "{TMP_HELPER}"));
run_program("/sbin/sh", "{TMP_HELPER}", "check", "delta") == "0" || abort("Unexpected device state");
run_program("/sbin/sh", "{TMP_HELPER}", "system", map_partition("system"), "{system_hash}") == "0" || abort("System mountpoint build required");
assert(unmap_partition("system"));
assert(package_extract_file("vendor_boot.img", "/dev/block/by-name/vendor_boot"));
run_program("/sbin/sh", "{TMP_HELPER}", "vendor_boot") == "0" || abort("Vendor BOOT readback failed");
ui_print("P3S_MONSTER_ABSOLUTE_MOUNT_{action.upper()}_VERIFIED");
'''
        path = scratch / f"SM-G998B-Monster-absolute-mount-{action}-twrp-owner-signed.zip"
        with ZipFile(path, "x", compression=ZIP_DEFLATED) as archive:
            for member, content in ((support["UPDATER"], updater), (support["EDIFY"], script.encode()),
                                    (support["CERTIFICATE"], cert.read_bytes()), (Path(TMP_HELPER).name, setup.encode()),
                                    ("vendor_boot.img", target)):
                archive.writestr(member, content)
        signed = signer["sign_zip"](path, keys / "package.pem", cert)
        digest = support["verify_cms"](path, cert, signed, scratch)
        with ZipFile(path) as archive:
            if archive.testzip() or archive.read("vendor_boot.img") != target:
                raise ValueError("Failed Vendor BOOT ZIP readback")
        receipt = path.with_suffix(".receipt.json")
        receipt.write_text(json.dumps({"action": action, "archive_sha256": digest, "system_sha256": system_hash,
                                       "source_vendor_boot_sha256": sha(source), "target_vendor_boot_sha256": sha(target),
                                       "persistent_write_partitions": ["vendor_boot"], "handset_verified": False}, indent=2) + "\n")
        products.extend((path, receipt))
    return products


def build(original, image, outputs, engineering_image=None):
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signer = runpy.run_path(str(SIGNING / "ota-sign.py"))
    proof = json.loads(image.with_name("system-receipt.json").read_text())
    path = "/my_engineering" if engineering_image else "/my_manifest"
    if not proof["signed_system_hashtree_verified"] or proof["added_path"] != path:
        raise ValueError("Expected the verified System candidate receipt")
    staging, = outputs.glob("*-my_manifest-install-twrp-owner-signed.zip")
    staging_sha = "6cfe191897feea240413b7c1783ffd99a854feddf775117e3767a7a25cc76fe5"
    if engineering_image:
        staging, = (outputs / "engineering-offline").glob("*-my_engineering-install-twrp-owner-signed.zip")
        staging_sha = "81cadf55692238e99d8f4a7f48c215a7e797636ebed4bf945b33499178795afb"
    if hash_file(staging) != staging_sha:
        raise ValueError("Expected the exact live-verified TWRP My Manifest baseline package")
    with ZipFile(staging) as archive:
        updater = archive.read(support["UPDATER"])
        guard = archive.read("p3s-monster-manifest-delta.sh").decode()
    if not engineering_image:
        original_vendor_boot = support["pinned_control"]()["vendor_boot"]
        if guard.count(original_vendor_boot) != 1:
            raise ValueError("Unexpected baseline Vendor BOOT precondition")
        guard = guard.replace(original_vendor_boot, VENDOR_BOOT).replace('layout) layout', '''system)
    device=$(readlink -f "$2") || fail "cannot resolve System mapper"
    [ -b "$device" ] || fail "invalid System mapper"
    [ "$(cat "/sys/class/block/${device##*/}/size")" = 13091496 ] || fail "unexpected System size"
    result=$(sha256sum "$device") || fail "cannot measure System hash"
    [ "${result%% *}" = "$3" ] || fail "System hash mismatch"
    ;;
layout) layout''')
    elif guard.count(ABSOLUTE_VENDOR_BOOT) != 1 or "\nsystem)\n" not in guard:
        raise ValueError("Unexpected live engineering baseline guard")
    subprocess.run(["sh", "-n"], input=guard.encode(), check=True)
    keys = SIGNING.parent / "owner-signing"
    cert = keys / "package.x509.pem"
    if support["sha"](signer["cert_der"](cert)) != support["OWNER_CERT_SHA"]:
        raise ValueError("Owner certificate fingerprint changed")
    # Use the candidate drive for large transient block data.
    with tempfile.TemporaryDirectory(dir=image.parent) as temp:
        scratch = Path(temp)
        ranges, files, hashes = compare(original, image, scratch)
        if hashes != (proof["original_sha256"], proof["candidate_sha256"]):
            raise ValueError("Source and candidate hashes differ from the filesystem receipt")
        products = []
        for action, source, target, contents in (("install", *hashes, files[1]),
                                                 ("rollback", *reversed(hashes), files[0])):
            listing, transfer, blocks = compressed_transfer(ranges, contents, scratch)
            name = f"SM-G998B-Monster-system-root-{action}-twrp-owner-signed.zip"
            path = scratch / name
            script = f'''ui_print("MonsterROM System root {action}");
assert(package_extract_file("{Path(TMP_HELPER).name}", "{TMP_HELPER}"));
run_program("/sbin/sh", "{TMP_HELPER}", "check", "delta") == "0" || abort("Unexpected device state");
run_program("/sbin/sh", "{TMP_HELPER}", "system", map_partition("system"), "{source}") == "0" || abort("Source System hash mismatch");
assert(unmap_partition("system"));
assert(block_image_update(map_partition("system"), package_extract_file("system.transfer.list"), "system.new.dat.br", "system.patch.dat"));
run_program("/sbin/sh", "{TMP_HELPER}", "system", map_partition("system"), "{target}") == "0" || abort("Target System hash mismatch");
assert(unmap_partition("system"));
ui_print("P3S_MONSTER_SYSTEM_ROOT_{action.upper()}_VERIFIED");
'''
            with ZipFile(path, "x", compression=ZIP_STORED) as archive:
                for item, data in ((support["UPDATER"], updater), (support["EDIFY"], script.encode()),
                                   (support["CERTIFICATE"], cert.read_bytes()), (Path(TMP_HELPER).name, guard.encode()),
                                   ("system.transfer.list", listing.encode()), ("system.patch.dat", b"")):
                    archive.writestr(item, data)
                archive.write(transfer, arcname="system.new.dat.br")
            signed = signer["sign_zip"](path, keys / "package.pem", cert)
            digest = support["verify_cms"](path, cert, signed, scratch)
            with ZipFile(path) as archive:
                if archive.testzip():
                    raise ValueError("Failed ZIP CRC readback")
            receipt = path.with_suffix(".receipt.json")
            receipt.write_text(json.dumps({"action": action, "archive_sha256": digest, "source_system_sha256": source,
                                           "target_system_sha256": target, "changed_4096_byte_blocks": blocks,
                                           "persistent_write_partitions": ["system"], "handset_verified": False}, indent=2) + "\n")
            products.extend((path, receipt))
        products.extend(mount_archives(outputs, scratch, hashes[1], updater, guard, support, signer, keys, cert,
                                      engineering_image))
        if any((image.parent / item.name).exists() for item in products):
            raise FileExistsError("Signed transfer already exists")
        for item in products:
            item.rename(image.parent / item.name)
            print(image.parent / item.name, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("original", "image", "outputs"):
        parser.add_argument(option, type=Path)
    parser.add_argument("--engineering-vendor-boot", type=Path)
    args = parser.parse_args()
    build(args.original, args.image, args.outputs, args.engineering_vendor_boot)
