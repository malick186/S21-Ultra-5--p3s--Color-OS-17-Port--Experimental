#!/usr/bin/env python3
"""Build guarded owner TWRP System repair and rollback ZIPs for RC9 WebView."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZIP_STORED, ZipFile


PROJECT = Path(__file__).resolve().parent.parent
SIGNING = PROJECT / "release-signing"
HELPER = "p3s-rc9-webview-memfd-check.sh"
RADIO_VENDOR = "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545"
MEDIA_ODM = "85f0fe9ac6ac6daec21d7644a252ad2bb5a64efedecaae61f4d46790d70733b0"


def guard(before, after, image_bytes, recovery, vendor_boot, pairs, *, companion="odm",
          mount_pattern="system|system_root|system_ext|tmp/system"):
    allowed = "|".join(f"{companion_hash}:{vendor_hash}" for companion_hash, vendor_hash in pairs)
    return f'''#!/sbin/sh
set -eu
measure_hash() {{
    test -b "$1" || return 1
    result=$(sha256sum "$1") || return 1
    printf '%s\\n' "${{result%% *}}"
}}
case "$1" in
check)
    test "$(measure_hash /dev/block/by-name/recovery)" = {recovery}
    test "$(measure_hash /dev/block/by-name/vendor_boot)" = {vendor_boot}
    {companion}=$(measure_hash "$3")
    vendor=$(measure_hash "$4")
    case "${companion}:$vendor" in
        {allowed}) ;;
        *) exit 1 ;;
    esac
    test -b "$2"
    target=$(readlink -f "$2")
    identity=$(cat "/sys/class/block/${{target##*/}}/dev")
    printf '%s\\n' "$identity" | grep -qxE '[0-9]+:[0-9]+'
    mounts=$(cat /proc/self/mountinfo)
    if printf '%s\\n' "$mounts" | grep -qE "^[0-9]+ [0-9]+ $identity | /({mount_pattern})(/| )"; then
        exit 1
    fi
    test "$(blockdev --getsize64 "$2")" = {image_bytes}
    test "$(measure_hash "$2")" = {before}
    ;;
verify)
    sync
    test "$(measure_hash "$2")" = {after}
    ;;
*) exit 1 ;;
esac
'''.encode()


def installer(action):
    return f'''getprop("ro.product.device") == "p3s" || abort("Unexpected device");
getprop("ro.boot.em.model") == "SM-G998B" || abort("Unexpected model");
getprop("ro.boot.bootloader") == "G998BXXSJHZC2" || abort("Unexpected bootloader");
getprop("ro.twrp.version") == "3.7.1_12-Chiclet_v2" || abort("Unexpected recovery");
assert(package_extract_file("{HELPER}", "/tmp/{HELPER}"));
run_program("/sbin/sh", "/tmp/{HELPER}", "check", map_partition("system"), map_partition("odm"), map_partition("vendor")) == "0" || abort("RC9 baseline mismatch or System mounted");
assert(block_image_update(map_partition("system"), package_extract_file("system.transfer.list"), "system.new.dat.br", "system.patch.dat"));
run_program("/sbin/sh", "/tmp/{HELPER}", "verify", map_partition("system")) == "0" || abort("RC9 System readback failed");
ui_print("P3S_RC9_WEBVIEW_MEMFD_{action.upper()}_VERIFIED");
'''.encode()


def verify_transfer(before, payload, transfer, expected_ranges, block, target_hash):
    lines = transfer.splitlines()
    parsed = []
    for line in lines[4:]:
        command, arguments = line.split()
        count, *coordinates = map(int, arguments.split(","))
        if command != "new" or count != len(coordinates) or count % 2:
            raise ValueError("Unexpected sparse System transfer command")
        parsed.extend([start, end] for start, end in zip(coordinates[::2], coordinates[1::2]))
    blocks = sum(end - start for start, end in parsed)
    if lines[:4] != ["4", str(blocks), "0", "0"] or parsed != expected_ranges:
        raise ValueError("The sparse transfer does not reproduce the measured sectors")

    digest = sha256()
    with before.open("rb") as original, subprocess.Popen(
            ["brotli", "-d", "-c", payload], stdout=subprocess.PIPE) as decoding:
        for start, end in parsed:
            position = start * block
            while original.tell() < position:
                data = original.read(min(4 << 20, position - original.tell()))
                if not data:
                    raise ValueError("A transfer position exceeds the source System")
                digest.update(data)
            remaining = (end - start) * block
            while remaining:
                replacement = decoding.stdout.read(min(4 << 20, remaining))
                if not replacement:
                    raise ValueError("Sparse System transfer has truncated replacement bytes")
                digest.update(replacement)
                remaining -= len(replacement)
            original.seek(end * block)
        while data := original.read(4 << 20):
            digest.update(data)
        extra = decoding.stdout.read()
        if decoding.wait() or extra or digest.hexdigest() != target_hash:
            raise ValueError("Applying the sparse transfer does not produce the exact destination image")


def build(updater_archive, original, staged, output, media_odm=False):
    trace = runpy.run_path(str(Path(__file__).with_name("package-rc9-tee-trace.py")))
    sparse = runpy.run_path(str(SIGNING / "build-monster-root-transfer.py"))
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    stage = runpy.run_path(str(SIGNING / "stage-sdk-full-system.py"))
    cert, key = (PROJECT / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    receipt = json.loads((staged / "system-receipt.json").read_bytes())
    core, image_bytes = stage["CORE_BYTES"], stage["IMAGE_BYTES"]
    extents = [list(extent[4:6]) for extent in stage["WEBVIEW_LIBCUTILS_EXTENTS"]]
    start, shared = extents[0]
    if shared != extents[1][0]:
        raise ValueError("Expected adjacent classifier and unwind EROFS extents")
    end = extents[1][1]
    expected = {"model": "SM-G998B", "source_sha256": stage["UNISKIA_SYSTEM"],
                "image_bytes": image_bytes, "erofs_check_passed": True, "erofs_metadata_identical": True,
                "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
                "webview_memfd_classifier": True, "changed_library": stage["WEBVIEW_LIBCUTILS_PATH"],
                "original_library_sha256": stage["WEBVIEW_LIBCUTILS_SHA"],
                "library_sha256": stage["WEBVIEW_LIBCUTILS_PATCHED_SHA"],
                "classifier_file_range": list(stage["WEBVIEW_CLASSIFIER_RANGE"]),
                "unwind_fde_program_file_range": list(stage["WEBVIEW_UNWIND_RANGE"]),
                "changed_filesystem_byte_ranges": extents}
    if any(receipt.get(field) != value for field, value in expected.items()):
        raise ValueError("Expected the exact verified RC9 WebView System staging receipt")

    with ZipFile(updater_archive) as package:
        updater = package.read(support["UPDATER"])
    cert_sha = sha256(signing["cert_der"](cert)).hexdigest()
    if sha256(updater).hexdigest() != support["UPDATER_SHA"] or cert_sha != support["OWNER_CERT_SHA"]:
        raise ValueError("Expected the tested TWRP updater and the pinned owner certificate")

    image = staged / "system.img"
    pairs = ((trace["AUDIO_QUEUE_ODM"], trace["CODEC2_VENDOR"]), (trace["RADIO_ODM"], RADIO_VENDOR))
    prefix = "SM-G998B-RC9-webview-memfd"
    if media_odm:
        pairs = ((MEDIA_ODM, RADIO_VENDOR),)
        prefix += "-media-odm"
    names = [f"{prefix}-{direction}-owner-signed.zip" for direction in ("install", "rollback")]
    paths = [part for name in names for part in (name, name + ".receipt.json")]
    if not output.is_dir() or any((output / name).exists() or (output / name).is_symlink() for name in paths):
        raise FileExistsError("Use an existing staging directory with unused ZIP and receipt names")

    with tempfile.TemporaryDirectory(prefix="rc9-webview-memfd-zip-", dir=output) as folder:
        scratch = Path(folder)
        ranges, positions, hashes = sparse["compare"](original, image, scratch, image_bytes=image_bytes)
        if hashes != (expected["source_sha256"], receipt["system_sha256"]):
            raise ValueError("Source or candidate partition differs from its exact verified image")
        block = sparse["BLOCK"]
        if any(not (start <= low * block < high * block <= end or core <= low * block < high * block <= image_bytes)
               for low, high in ranges):
            raise ValueError("The transfer changes sectors outside the measured libcutils extents and AVB tail")

        for index, action in enumerate(("install", "rollback")):
            before, after = hashes[index], hashes[1 - index]
            helper = guard(before, after, image_bytes, trace["RECOVERY"], trace["VENDOR_BOOT"], pairs)
            subprocess.run(["sh", "-n"], input=helper, check=True)
            transfer, payload, blocks = sparse["compressed_transfer"](ranges, positions[1 - index], scratch)
            verify_transfer((original, image)[index], payload, transfer, ranges, block, after)

            name = names[index]
            package_path = scratch / name
            with ZipFile(package_path, "x", compression=ZIP_STORED) as package:
                entries = {support["UPDATER"]: updater, support["EDIFY"]: installer(action),
                           support["CERTIFICATE"]: cert.read_bytes(), HELPER: helper,
                           "system.transfer.list": transfer.encode(), "system.patch.dat": b""}
                for entry, contents in entries.items():
                    package.writestr(entry, contents)
                package.write(payload, "system.new.dat.br")
            signed = signing["sign_zip"](package_path, key, cert)
            archive_hash = support["verify_cms"](package_path, cert, signed, scratch)
            with ZipFile(package_path) as package:
                if package.testzip() or set(package.namelist()) != set(entries) | {"system.new.dat.br"}:
                    raise ValueError("The signed WebView ZIP failed content verification")
                if sha256(package.read("system.new.dat.br")).hexdigest() != sparse["hash_file"](payload):
                    raise ValueError("The signed WebView ZIP does not carry the verified transfer")
            record = {"archive_sha256": archive_hash, "bytes": package_path.stat().st_size, "blocks": blocks,
                      "only_write": "system", "source_system_sha256": before, "target_system_sha256": after,
                      "changed_ranges": ranges, "owner_certificate_sha256": cert_sha, "owner_cms_verified": True,
                      "exact_sparse_apply_verified": True, "handset_execution_verified": False,
                      "allowed_odm_vendor_pairs": [{"odm_sha256": odm, "vendor_sha256": vendor} for odm, vendor in pairs]}
            (scratch / (name + ".receipt.json")).write_text(json.dumps(record, indent=2) + "\n")
            print(name, blocks, archive_hash, flush=True)
        for name in paths:
            (scratch / name).rename(output / name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("updater-archive", "original", "staged", "output"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    parser.add_argument("--media-odm", action="store_true")
    build(**vars(parser.parse_args()))
