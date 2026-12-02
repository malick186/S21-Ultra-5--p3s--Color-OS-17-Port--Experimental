#!/usr/bin/env python3
"""Package a BOOT-only diagnostic and exact rollback for the measured p3s control."""

import argparse
import hashlib
import json
import re
import runpy
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile


SIGNING = Path(__file__).resolve().parent
PROJECT = SIGNING.parent
UPDATER_DIRECTORY = "META-INF/com/google/android/"
UPDATER = UPDATER_DIRECTORY + "update-binary"
EDIFY = UPDATER_DIRECTORY + "updater-script"
CERTIFICATE = "META-INF/com/android/otacert"
HELPER = "p3s-boot-diagnostic-check.sh"
HELPER_PATH = "/tmp/" + HELPER
MANIFEST = "p3s-boot-diagnostic.json"
OWNER_CERT_SHA = "98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57"
RECOVERY_SHA = "004ebbb37f200e9d6072281e50ca465aa8b55f5050c8014f3fc382b45949d5dd"
UPDATER_SHA = "28378c9dcae8a0e6035e5f90e66c2a128eab3cce2982e43aa33424542507664a"
PARTITION_BYTES = {"boot": 67_108_864, "vendor_boot": 67_108_864, "dtbo": 8_388_608,
                   "vbmeta": 65_536, "vbmeta_system": 65_536, "recovery": 67_108_864,
                   "super": 11_744_051_200}
BASELINE_LAYOUT = (
    ("system", 2_048, 13_091_496),
    ("vendor", 13_093_888, 4_567_128),
    ("product", 17_661_952, 2_238_752),
    ("odm", 19_901_440, 8_192),
)
GROUP_MAX = 11_739_856_896
BOOT_PATH = "/dev/block/by-name/boot"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned_control():
    return runpy.run_path(str(SIGNING / "Stage-C2BootDelivery.py"))["CONTROL"]


def load_control(path, pinned):
    entries = [UPDATER, *(f"{name}.img" for name in pinned)]
    with ZipFile(path) as archive:
        names = archive.namelist()
        if any(names.count(name) != 1 for name in entries):
            raise ValueError("The control ZIP must contain each required source exactly once")
        updater = archive.read(UPDATER)
        if sha(updater) != UPDATER_SHA:
            raise ValueError("The control ZIP does not carry the measured p3s updater")
        for name, digest in pinned.items():
            image = archive.read(f"{name}.img")
            if len(image) != PARTITION_BYTES[name] or sha(image) != digest:
                raise ValueError(f"The supplied control ZIP does not match the measured p3s {name}")
        boot = archive.read("boot.img")
    return updater, boot


def layout_assertions():
    """Guard the primary slot-zero metadata records measured in the RC1 lpdump."""
    header_offset = 3 * 4096
    partition_table = b"".join(
        struct.pack("<36sIIII", name.encode(), 1, index, 1, 1)
        for index, (name, _, _) in enumerate(BASELINE_LAYOUT)
    )
    extent_table = b"".join(
        struct.pack("<QIQI", sectors, 0, start, 0) for _, start, sectors in BASELINE_LAYOUT
    )
    group_table = struct.pack("<36sIQ36sIQ", b"default", 0, 0, b"group_basic", 0, GROUP_MAX)
    descriptors = b"".join(struct.pack("<III", *item) for item in (
        (0, 4, 52), (len(partition_table), 4, 24), (304, 2, 48), (400, 1, 64),
    ))
    tables = partition_table + extent_table + group_table
    block_offset = header_offset + 128 + len(tables)
    checks = (
        (4096, struct.pack("<II", 0x616C4467, 52), "geometry"),
        (4096 + 40, struct.pack("<II", 65536, 2), "metadata capacity and slots"),
        (header_offset, struct.pack("<IHHI", 0x414C5030, 10, 0, 128), "metadata header"),
        (header_offset + 44, struct.pack("<I", len(tables) + 64), "metadata table size"),
        (header_offset + 80, descriptors, "table descriptors"),
        (header_offset + 128, tables, "partition groups and extents"),
        (block_offset, struct.pack("<Q", 2048), "first usable sector"),
        (block_offset + 16, struct.pack("<Q36sI", PARTITION_BYTES["super"], b"super", 0), "block device"),
    )
    return "\n".join(f'    expect_bytes {offset} "{data.hex()}" "{label}"' for offset, data, label in checks)


def recovery_helper(control, source_sha, destination_sha, recovery_sha=RECOVERY_SHA):
    companions = {name: digest for name, digest in control.items() if name != "boot"}
    companions["recovery"] = recovery_sha
    companion_checks = "\n".join(
        f'    exact_hash {name} {PARTITION_BYTES[name] // 512} "{digest}"'
        for name, digest in companions.items()
    )
    head = r'''#!/sbin/sh
set -eu
fail() { printf 'p3s BOOT diagnostic: %s\n' "$*" >&2; exit 1; }
block() {
    dev=$(readlink -f "/dev/block/by-name/$1") || fail "cannot resolve $1"
    [ -b "$dev" ] || fail "invalid block device $1"
    sectors=$(cat "/sys/class/block/${dev##*/}/size") || fail "cannot measure $1"
    [ "$sectors" = "$2" ] || fail "unexpected sector count for $1"
    printf '%s\n' "$dev"
}
exact_hash() {
    device=$(block "$1" "$2") || exit 1
    result=$(dd if="$device" bs=4096 count="$(($2 / 8))" 2>/dev/null | sha256sum) || fail "cannot hash $1"
    [ "${result%% *}" = "$3" ] || fail "unexpected full partition hash for $1"
}
expect_bytes() {
    found=$(od -An -v -tx1 -j "$1" -N "$((${#2} / 2))" "$metadata" | tr -d '[:space:]') ||
        fail "cannot read super metadata $3"
    [ "$found" = "$2" ] || fail "unexpected super metadata $3"
}
case "${1:-}" in
check)
    [ "$(id -u)" = 0 ] || fail "recovery root required"
    [ "$(getprop ro.product.device)" = p3s ] || fail "unexpected recovery device"
    [ "$(getprop ro.boot.em.model)" = SM-G998B ] || fail "unexpected model"
    [ "$(getprop ro.boot.bootloader)" = G998BXXSJHZC2 ] || fail "unexpected bootloader"
    [ "$(getprop ro.boot.rp)" = 19 ] || fail "unexpected rollback revision"
    [ "$(getprop ro.boot.verifiedbootstate)" = orange ] || fail "unexpected verified boot state"
    [ "$(getprop ro.boot.flash.locked)" != 1 ] || fail "locked bootloader"
    [ "$(getprop ro.boot.vbmeta.device_state)" != locked ] || fail "locked bootloader"
    [ "$(getprop ro.orangefox.boot)" = 1 ] || fail "exact owner OrangeFox required"
'''
    boot_sectors = PARTITION_BYTES["boot"] // 512
    return head + f'''    exact_hash boot {boot_sectors} "{source_sha}"
{companion_checks}
    super_device=$(block super {PARTITION_BYTES["super"] // 512}) || exit 1
    metadata=$(mktemp /tmp/p3s-boot-diagnostic.XXXXXX) || fail "cannot allocate recovery scratch file"
    trap 'rm -f "$metadata"' EXIT
    dd if="$super_device" of="$metadata" bs=4096 count=4 2>/dev/null || fail "cannot read super metadata"
{layout_assertions()}
    ;;
verify)
    sync || fail "BOOT write sync failed"
    exact_hash boot {boot_sectors} "{destination_sha}"
    ;;
*) fail "unexpected helper operation" ;;
esac
'''


def recovery_script(action):
    return f'''ui_print("p3s BOOT diagnostic {action}");
assert(package_extract_file("{HELPER}", "{HELPER_PATH}"));
run_program("/sbin/sh", "{HELPER_PATH}", "check") == "0" || abort("Device checks failed before BOOT write");
assert(package_extract_file("boot.img", "{BOOT_PATH}"));
run_program("/sbin/sh", "{HELPER_PATH}", "verify") == "0" || abort("BOOT partition readback failed");
ui_print("P3S_BOOT_DIAGNOSTIC_{action.upper()}_VERIFIED");
'''


def validate_installer(script, helper):
    # Check the Edify subset already used by the measured RC4 updater.
    literal = r'"[A-Za-z0-9_. /-]+"'
    patterns = (
        rf"ui_print\({literal}\);",
        rf"assert\(package_extract_file\({literal}, {literal}\)\);",
        rf'run_program\({literal}, {literal}, {literal}\) == "0" \|\| abort\({literal}\);',
    )
    lines = script.splitlines()
    if len(lines) != 6 or any(not any(re.fullmatch(pattern, line) for pattern in patterns) for line in lines):
        raise ValueError("Unexpected generated Edify syntax")
    writes = re.findall(r'package_extract_file\("([^"]+)", "([^"]+)"\)', script)
    check_step = script.index('"check")')
    write_step = script.index(BOOT_PATH)
    verify_step = script.index('"verify")')
    if writes != [(HELPER, HELPER_PATH), ("boot.img", BOOT_PATH)] or not check_step < write_step < verify_step:
        raise ValueError("The generated installer does not guard exactly one BOOT write")
    subprocess.run(["sh", "-n"], input=helper.encode(), check=True)


def verify_cms(archive_path, certificate, signer, scratch):
    with ZipFile(archive_path) as archive:
        comment = archive.comment
    size, marker, repeated = struct.unpack("<HHH", comment[-6:])
    prefix = archive_path.stat().st_size - size - 2
    if size != len(comment) or size != repeated or marker != 0xFFFF or prefix != signer["signed_bytes"]:
        raise ValueError("The Android ZIP signature footer failed readback")
    envelope = scratch / "signature.der"
    envelope.write_bytes(comment[:-6])
    cmd = ["openssl", "cms", "-verify", "-binary", "-noverify", "-nointern", "-verify_retcode",
           "-inform", "DER", "-in", str(envelope), "-certfile", str(certificate),
           "-content", "/dev/stdin", "-out", "/dev/null"]
    digest = hashlib.sha256()
    with archive_path.open("rb") as stream, subprocess.Popen(cmd, stdin=subprocess.PIPE) as verifier:
        with verifier.stdin:
            remaining = prefix
            while remaining:
                chunk = stream.read(min(remaining, 1 << 20))
                if not chunk:
                    raise ValueError("Signed ZIP ended before the covered byte range")
                verifier.stdin.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
        if verifier.wait() or digest.hexdigest() != signer["signed_prefix_sha256"]:
            raise ValueError("Independent owner CMS verification failed")
        tail = stream.read()
        if tail != struct.pack("<H", size) + comment:
            raise ValueError("ZIP signature tail differs from the verified envelope")
        digest.update(tail)
    return digest.hexdigest()


def create_archive(path, action, variant, updater, boot, source_sha, control, key, cert, signing, scratch):
    target_sha = sha(boot)
    edify = recovery_script(action)
    helper = recovery_helper(control, source_sha, target_sha)
    validate_installer(edify, helper)
    metadata = {
        "model": "SM-G998B", "device": "p3s", "bootloader": "G998BXXSJHZC2", "bootloader_rp": 19,
        "verified_boot_state": "orange", "recovery": "exact_owner_orangefox", "variant": variant, "action": action,
        "persistent_write_partitions": ["boot"],
        "boot_bytes": len(boot), "expected_boot_before_sha256": source_sha,
        "expected_boot_after_sha256": target_sha,
        "expected_nonboot_sha256": {**{name: value for name, value in control.items() if name != "boot"},
                                     "recovery": RECOVERY_SHA},
        "super_metadata": {"bytes_read": 16_384, "scope": "primary slot-zero LP layout only",
                           "layout": [dict(name=name, physical_start_sector=start, sectors=sectors)
                                      for name, start, sectors in BASELINE_LAYOUT]},
        "limitations": [
            "Preconditions are the measured booting One UI RC1 control layout, preserved control companions and owner OrangeFox.",
            "The layout guard verifies logical partition names, sizes, groups and extents without reading logical payload contents.",
            "This package does not establish Samsung bootloader admission, persistent diagnostic recovery, or Android bootability.",
            "A separate owner-approved action is required to run the package or boot the result.",
        ],
    }
    cert_bytes = cert.read_bytes()
    entries = {UPDATER: updater, EDIFY: edify.encode(), HELPER: helper.encode(), "boot.img": boot,
               CERTIFICATE: cert_bytes, MANIFEST: (json.dumps(metadata, indent=2) + "\n").encode()}
    with ZipFile(path, "x", compression=ZIP_STORED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    signer = signing["sign_zip"](path, key, cert)
    with ZipFile(path) as archive:
        if set(archive.namelist()) != set(entries) or archive.testzip() is not None:
            raise ValueError("ZIP members or CRC readback differ from the checked package")
        if any(archive.read(name) != expected for name, expected in entries.items()):
            raise ValueError("ZIP bytes differ from the generated package sources")
    archive_sha = verify_cms(path, cert, signer, scratch)
    return {**metadata, "archive": path.name, "archive_bytes": path.stat().st_size, "archive_sha256": archive_sha,
            "signer": signer, "official_openssl_detached_cms_verified_with_exact_owner_certificate": True,
            "host_edify_subset_and_shell_syntax_validated": True}


def build(baseline_zip, candidate_path, output_dir, variant):
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", variant):
        raise ValueError("For --variant use lowercase words separated by hyphens")
    if candidate_path.stat().st_size != PARTITION_BYTES["boot"]:
        raise ValueError("Candidate BOOT must fill the measured 64 MiB partition")
    candidate = candidate_path.read_bytes()
    if not candidate.startswith(b"ANDROID!") or candidate[-64:-60] != b"AVBf":
        raise ValueError("Candidate BOOT must carry an Android boot header and an AVB footer")
    control = pinned_control()
    if sha(candidate) == control["boot"]:
        raise ValueError("Candidate BOOT is identical to the rollback control")
    updater, baseline_boot = load_control(baseline_zip, control)
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    key = PROJECT / "owner-signing" / "package.pem"
    cert = PROJECT / "owner-signing" / "package.x509.pem"
    if sha(signing["cert_der"](cert)) != OWNER_CERT_SHA:
        raise ValueError("The local owner certificate does not match the trusted recovery identity")

    stem = f"SM-G998B-C2-BOOT-diagnostic-{variant}"
    names = [f"{stem}-{action}-owner-signed.zip" for action in ("install", "rollback")]
    output_dir.mkdir(parents=True, exist_ok=True)
    names_and_receipts = names + [name + ".receipt.json" for name in names]
    if any((output_dir / name).exists() for name in names_and_receipts):
        raise ValueError("An output archive or receipt already exists for this variant")
    with tempfile.TemporaryDirectory(prefix="p3s-boot-diagnostic-", dir=output_dir) as temporary:
        scratch = Path(temporary)
        for name, action, payload, before in zip(names, ("install", "rollback"),
                                                 (candidate, baseline_boot), (control["boot"], sha(candidate))):
            receipt = create_archive(scratch / name, action, variant, updater, payload, before,
                                     control, key, cert, signing, scratch)
            (scratch / (name + ".receipt.json")).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        for name in names_and_receipts:
            (scratch / name).rename(output_dir / name)
    return [output_dir / name for name in names_and_receipts]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-zip", type=Path, required=True)
    parser.add_argument("--candidate-boot", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--variant", default="kernel-only")
    args = parser.parse_args()
    try:
        paths = build(args.baseline_zip, args.candidate_boot, args.output_dir, args.variant)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Cannot build BOOT diagnostic packages: {error}\n")
    for path in paths:
        print(path)


if __name__ == "__main__":
    main()
