#!/usr/bin/env python3
"""Build guarded, owner-signed TWRP packages for the RC9 Exynos telephony repair."""

import argparse
import hashlib
import json
import re
import runpy
import shutil
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile


PROJECT = Path(__file__).resolve().parent.parent
SIGNING = PROJECT / "release-signing"
SYSTEM_BYTES = 807_600_128
SYSTEM_SHA = "ac624e5278e1ed9b8bd8595d8c754c6216cb18669b7f3567aaa7fb9fccfb7986"
FIRST_TRIAL_SYSTEM_SHA = "c72d971071793bdef150608ee1d204eeba3086107e5c0888cc577878e2395e8a"
COMPANIONS = {
    "system_ext": "51bf3c3b7699f3161e89effe437415242cd64f69843134cf0b775d1b81141b6e",
    "odm": "ad2bdb923ce59b5c2876508bc68af90c850d4b343ac90e2c86f77c9bc9393e55",
    "vendor": "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545",
    "recovery": "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01",
    "vendor_boot": "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c",
}
HELPER = "p3s-rc9-exynos-telephony-check.sh"
ARCHIVE_PREFIX = "SM-G998B-RC9-exynos-telephony"
HASH = re.compile(r"[0-9a-f]{64}\Z")


def guard(before, after):
    return f'''#!/sbin/sh
set -eu
fail() {{ printf 'RC9 telephony: %s\n' "$*" >&2; exit 1; }}
measure_hash() {{
    test -b "$1" || fail "not a block device: $1"
    result=$(sha256sum "$1") || fail "cannot hash $1"
    printf '%s\n' "${{result%% *}}"
}}
check_hash() {{
    actual=$(measure_hash "$1") || exit 1
    test "$actual" = "$2" || fail "$3 SHA-256 mismatch ($actual)"
}}
case "$1" in
check)
    check_hash /dev/block/by-name/recovery {COMPANIONS["recovery"]} recovery
    check_hash /dev/block/by-name/vendor_boot {COMPANIONS["vendor_boot"]} vendor_boot
    test -b "$2" || fail "invalid System mapper"
    target=$(readlink -f "$2") || fail "cannot resolve System mapper"
    identity=$(cat "/sys/class/block/${{target##*/}}/dev") || fail "cannot identify System mapper"
    printf '%s\n' "$identity" | grep -qxE '[0-9]+:[0-9]+' || fail "invalid System identity"
    mounts=$(cat /proc/self/mountinfo) || fail "cannot inspect mounts"
    if printf '%s\n' "$mounts" | grep -qE "^[0-9]+ [0-9]+ $identity | /(system|system_root|system_ext|tmp/system|mnt/system)(/| )"; then
        fail "System or System Ext is mounted"
    fi
    test "$(blockdev --getsize64 "$2")" = {SYSTEM_BYTES} || fail "unexpected System size"
    check_hash "$3" {COMPANIONS["system_ext"]} system_ext
    check_hash "$4" {COMPANIONS["odm"]} odm
    check_hash "$5" {COMPANIONS["vendor"]} vendor
    check_hash "$2" {before} system
    ;;
verify)
    sync || fail "System sync failed"
    check_hash "$2" {after} system
    ;;
*) exit 1 ;;
esac
'''.encode()


def installer(action):
    script = f'''getprop("ro.product.device") == "p3s" || abort("Unexpected device");
getprop("ro.boot.em.model") == "SM-G998B" || abort("Unexpected model");
getprop("ro.boot.bootloader") == "G998BXXSJHZC2" || abort("Unexpected bootloader");
getprop("ro.twrp.version") == "3.7.1_12-Chiclet_v2" || abort("Unexpected recovery");
assert(package_extract_file("{HELPER}", "/tmp/{HELPER}"));
run_program("/sbin/sh", "/tmp/{HELPER}", "check", map_partition("system"), map_partition("system_ext"), map_partition("odm"), map_partition("vendor")) == "0" || abort("RC9 baseline mismatch or System mounted");
'''
    if action != "preflight":
        script += f'''assert(block_image_update(map_partition("system"), package_extract_file("system.transfer.list"), "system.new.dat.br", "system.patch.dat"));
run_program("/sbin/sh", "/tmp/{HELPER}", "verify", map_partition("system")) == "0" || abort("RC9 System readback failed");
'''
    return (script + f'ui_print("P3S_RC9_EXYNOS_TELEPHONY_{action.upper()}_VERIFIED");\n').encode()


def verify_transfer(original, compressed, transfer, expected_ranges, block, digest):
    lines = transfer.splitlines()
    ranges = []
    for line in lines[4:]:
        command, coordinates = line.split()
        count, *bounds = map(int, coordinates.split(","))
        if command != "new" or count != len(bounds) or count % 2:
            raise ValueError("Invalid new-only System transfer")
        ranges.extend([low, high] for low, high in zip(bounds[::2], bounds[1::2]))
    blocks = sum(high - low for low, high in ranges)
    if ranges != expected_ranges or lines[:4] != ["4", str(blocks), "0", "0"]:
        raise ValueError("System transfer does not match the audited sector list")

    def read_into_hash(stream, count):
        while count:
            chunk = stream.read(min(count, 4 << 20))
            if not chunk:
                raise ValueError("System transfer ended early")
            result.update(chunk)
            count -= len(chunk)

    result = hashlib.sha256()
    with original.open("rb") as source, subprocess.Popen(
            ["brotli", "-d", "-c", compressed], stdout=subprocess.PIPE) as decoder:
        for low, high in ranges:
            read_into_hash(source, low * block - source.tell())
            read_into_hash(decoder.stdout, (high - low) * block)
            source.seek(high * block)
        read_into_hash(source, SYSTEM_BYTES - source.tell())
        if decoder.stdout.read(1) or decoder.wait() or result.hexdigest() != digest:
            raise ValueError("System transfer does not reconstruct its exact destination image")


def build(updater_archive, original, candidate, output, rollback_source_sha256=None, current=None):
    sparse = runpy.run_path(str(SIGNING / "build-monster-root-transfer.py"))
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    cert, key = (PROJECT / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    stage = json.loads((candidate.parent / "system-receipt.json").read_bytes())
    expected = {"model": "SM-G998B", "source_sha256": SYSTEM_SHA, "image_bytes": SYSTEM_BYTES,
                "erofs_check_passed": True, "standalone_hashtree_verified": True,
                "all_filesystem_metadata_verified": True, "enforcing_policy_changed": False}
    if any(stage.get(field) != value for field, value in expected.items()):
        raise ValueError("Expected the verified Exynos telephony System staging receipt")
    candidate_hash = stage.get("system_sha256", "")
    if not isinstance(candidate_hash, str) or not HASH.fullmatch(candidate_hash) or candidate_hash == SYSTEM_SHA:
        raise ValueError("The staging receipt must identify a new, exact System image")
    if rollback_source_sha256 is not None and not HASH.fullmatch(rollback_source_sha256):
        raise ValueError("Use the freshly measured 64-character lowercase partial System SHA-256")
    if current is not None and rollback_source_sha256 is not None:
        raise ValueError("A new trial and a partial rollback are separate package builds")
    source_image = original if current is None else current
    source_hash = SYSTEM_SHA if current is None else FIRST_TRIAL_SYSTEM_SHA
    if candidate_hash == source_hash:
        raise ValueError("The new System must differ from the installed trial")

    with ZipFile(updater_archive) as archive:
        if archive.namelist().count(support["UPDATER"]) != 1:
            raise ValueError("Expected exactly one tested TWRP updater")
        updater = archive.read(support["UPDATER"])
    cert_sha = hashlib.sha256(signing["cert_der"](cert)).hexdigest()
    if hashlib.sha256(updater).hexdigest() != support["UPDATER_SHA"] or cert_sha != support["OWNER_CERT_SHA"]:
        raise ValueError("Expected the tested TWRP updater and installed owner certificate")

    if rollback_source_sha256 is None:
        profiles = {"preflight": (source_hash, source_hash), "install": (source_hash, candidate_hash),
                    "rollback": (candidate_hash, SYSTEM_SHA)}
        prefix = ARCHIVE_PREFIX if current is None else ARCHIVE_PREFIX + "-v2"
    else:
        profiles = {"preflight": (rollback_source_sha256, rollback_source_sha256),
                    "rollback": (rollback_source_sha256, SYSTEM_SHA)}
        prefix = f"{ARCHIVE_PREFIX}-partial-{rollback_source_sha256[:12]}"
    names = {action: f"{prefix}-{action}-owner-signed.zip" for action in profiles}
    artifacts = [path for name in names.values() for path in (name, name + ".receipt.json")]
    if not output.is_dir() or any((output / path).exists() or (output / path).is_symlink() for path in artifacts):
        raise FileExistsError("Use an existing output directory with unused ZIP and receipt paths")

    with tempfile.TemporaryDirectory(prefix="rc9-exynos-telephony-") as temporary:
        scratch = Path(temporary)
        if original.stat().st_size != SYSTEM_BYTES or sparse["hash_file"](original) != SYSTEM_SHA:
            raise ValueError("The full rollback image does not match the known-good System")
        if rollback_source_sha256 is None:
            ranges, positions, measured = sparse["compare"](source_image, candidate, scratch, image_bytes=SYSTEM_BYTES)
        else:
            measured = tuple(sparse["hash_file"](path) for path in (original, candidate))
        if measured != (source_hash, candidate_hash) or any(
                path.stat().st_size != SYSTEM_BYTES for path in (source_image, candidate)):
            raise ValueError("Source or candidate System does not match the audited partition")

        block = sparse["BLOCK"]
        for action, (before, after) in profiles.items():
            helper = guard(before, after)
            subprocess.run(["sh", "-n"], input=helper, check=True)
            entries = {support["UPDATER"]: updater, support["EDIFY"]: installer(action),
                       support["CERTIFICATE"]: cert.read_bytes(), HELPER: helper}
            if action == "preflight":
                transfer_ranges, blocks, payload = [], 0, None
            else:
                # A complete rollback overwrites every System block, including a torn sector.
                transfer_ranges = ranges if action == "install" else [[0, SYSTEM_BYTES // block]]
                file = positions[1] if action == "install" else original
                transfer, payload, blocks = sparse["compressed_transfer"](transfer_ranges, file, scratch)
                verification_source = source_image if action == "install" else original
                verify_transfer(verification_source, payload, transfer, transfer_ranges, block, after)
                entries.update({"system.transfer.list": transfer.encode(), "system.patch.dat": b""})

            path = scratch / names[action]
            with ZipFile(path, "x", compression=ZIP_STORED) as archive:
                for name, contents in entries.items():
                    archive.writestr(name, contents)
                if payload is not None:
                    archive.write(payload, "system.new.dat.br")
            signed = signing["sign_zip"](path, key, cert)
            archive_hash = support["verify_cms"](path, cert, signed, scratch)
            with ZipFile(path) as archive:
                expected_entries = set(entries) | ({"system.new.dat.br"} if payload is not None else set())
                if set(archive.namelist()) != expected_entries or any(
                        archive.read(name) != contents for name, contents in entries.items()):
                    raise ValueError("The signed telephony ZIP failed entry readback")
                if payload is not None:
                    with archive.open("system.new.dat.br") as archived_payload:
                        archived_hash = hashlib.file_digest(archived_payload, "sha256").hexdigest()
                    if archived_hash != sparse["hash_file"](payload):
                        raise ValueError("The signed telephony ZIP does not carry the verified transfer")

            record = {"action": action, "archive_sha256": archive_hash, "bytes": path.stat().st_size,
                      "blocks": blocks, "written_ranges": transfer_ranges,
                      "persistent_write_partitions": [] if action == "preflight" else ["system"],
                      "source_system_sha256": before, "target_system_sha256": after,
                      "expected_companion_sha256": COMPANIONS, "owner_certificate_sha256": cert_sha,
                      "owner_cms_verified": True, "exact_transfer_verified": payload is not None,
                      "handset_execution_verified": False}
            (scratch / (path.name + ".receipt.json")).write_text(json.dumps(record, indent=2) + "\n")
            print(path.name, blocks, archive_hash, flush=True)
        for name in artifacts:
            source = scratch / name
            destination = output / name
            with source.open("rb") as before, destination.open("xb") as after:
                shutil.copyfileobj(before, after, length=4 << 20)
            if sparse["hash_file"](source) != sparse["hash_file"](destination):
                raise ValueError(f"Exported package artifact did not match: {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("updater-archive", "original", "candidate", "output"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    parser.add_argument("--current", type=Path, help="Installed first-trial System image for the corrected update")
    parser.add_argument("--rollback-source-sha256", help="Measured partial System hash for a new signed preflight and full rollback pair")
    build(**vars(parser.parse_args()))
