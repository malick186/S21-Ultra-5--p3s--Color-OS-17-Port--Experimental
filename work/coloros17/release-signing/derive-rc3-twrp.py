#!/usr/bin/env python3
"""Retarget a verified RC3 staging copy to the exact admitted owner-TWRP bootstrap."""

import argparse
import base64
import binascii
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
TOOLS = runpy.run_path(str(HERE / "repair-owner-installer.py"))
VERIFY = runpy.run_path(str(HERE / "verify-owner-package.py"))["verify"]
SIGN = TOOLS["PACKAGER"]["SIGNING"]
RELEASES = Path("/mnt/d/Codex-ROM/p3s/releases")
ARCHIVE = "SM-G998B-ColorOS-17.0.1.203-RC3-owner-signed.zip"
DERIVATIVE = "SM-G998B-ColorOS-17.0.1.203-RC3-TWRP-owner-signed.zip"
ORIGINAL_SHA = "64172efc95c30be7ac6ebb594320e5342782b85f97c598593067e122e3b3f0a8"
OWNER = "98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57"
HELPER = TOOLS["HELPER"]
HELPER_SHA = "ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c"
VERSION = "3.7.1_12-Chiclet_v2"
INITIAL = {
    "boot": "9d405a0c06e14403bff0a260d51833121877e0812d105eaac99278ebdbc05642",
    "vendor_boot": "f5b18d6b18230702cef98d80f4543a0f452cddb5829310b3acdafd6d600a60b5",
    "dtbo": "f7c96bf0fb7dc67c82c05c7ed02cc74aa40e5f1f8ae68f2b6b47cc38e556dd34",
    "recovery": "004ebbb37f200e9d6072281e50ca465aa8b55f5050c8014f3fc382b45949d5dd",
    "vbmeta": "fc13fc14b15adfcf5f495eb2764f679784e41a57add49dfe1dde79798059d221",
}
STOCK_C2 = {
    "boot": "28818995d6c3060df19602a0104c2c7dac9861f31f2620f9dab8466e6cdf51a1",
    "vendor_boot": "f5b18d6b18230702cef98d80f4543a0f452cddb5829310b3acdafd6d600a60b5",
    "dtbo": "f7c96bf0fb7dc67c82c05c7ed02cc74aa40e5f1f8ae68f2b6b47cc38e556dd34",
    "vbmeta_system": "5be409f10bace1c3bf68410ae48f9fa3f978750640a44f204d4817c687e7338f",
}
TWRP_SOURCE = "2a5b989f98f47cad25b455fafcc0e9cedde914771234b4b85821b5c7fc3ca44a"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def bootstrap(receipt, recovery, vbmeta, expected_recovery, expected_vbmeta, cert):
    proof = read(receipt)
    items = {"recovery": (recovery, expected_recovery, 67108864, proof["recovery_sha256"]),
             "vbmeta": (vbmeta, expected_vbmeta, 65536, proof["root_vbmeta_sha256"])}
    for name, (path, expected, length, recorded) in items.items():
        if not re.fullmatch(r"[0-9a-f]{64}", expected) or expected != recorded or path.stat().st_size != length:
            raise ValueError(f"The TWRP bootstrap {name} does not match the separately pinned receipt")
        if sha(path.read_bytes()) != expected:
            raise ValueError(f"The TWRP bootstrap {name} bytes changed")
    if (proof["target_model"] != "SM-G998B" or proof["target_stock_build"] != "G998BXXSJHZC2"
            or not proof["aosp_recovery_signature_and_hash_verified"]):
        raise ValueError("The TWRP bootstrap targets a different device lineage")
    if expected_recovery == INITIAL["recovery"]:
        raise ValueError("The expected recovery image is still the original OrangeFox bootstrap")
    parser = runpy.run_path(str(HERE / "inspect-recovery-trust.py"))
    reference = runpy.run_path(str(HERE.parent / "overlay-build/inspect-p3s-boot-reference.py"))
    _, _, ramdisk = parser["section"](recovery.read_bytes(), reference)
    found = False
    for name, _, content in reference["entries"](ramdisk):
        if not name.endswith("otacerts.zip"):
            continue
        with ZipFile(BytesIO(content)) as ring:
            if cert.read_bytes() in [ring.read(entry) for entry in ring.namelist()]:
                found = True
                break
    if not found:
        raise ValueError("The exact owner certificate is absent from the new recovery trust store")
    return {"recovery": expected_recovery, "vbmeta": expected_vbmeta}


def helper_for_twrp(data, targets):
    if sha(data) != HELPER_SHA or b'size_check "$dev" "$((blocks * 8))";' not in data:
        raise ValueError("The RC3 full-image and geometry check is not the installed signed helper")
    updated = data
    sizes = TOOLS["PACKAGER"]["PIT_BYTES"]
    for name, old in INITIAL.items():
        lead = f"  exact_hash /dev/block/by-name/{name} {sizes[name] // 4096} ".encode()
        previous = lead + old.encode() + b"\n"
        if updated.count(previous) != 1:
            raise ValueError(f"The original {name} guard is not unique and exact")
        updated = updated.replace(previous, lead + targets[name].encode() + b"\n")
    for name in ("boot", "vendor_boot", "dtbo", "recovery", "vbmeta"):
        line = f"  size_check /dev/block/by-name/{name} {sizes[name] // 512}\n".encode()
        if updated.count(line) != 1:
            raise ValueError(f"Cannot confirm the duplicate size check for {name}")
        updated = updated.replace(line, b"")
    line = b"  size_check /dev/block/by-name/vbmeta_system 128\n"
    if updated.count(line) != 1 or updated.count(b"check)\n") != 1:
        raise ValueError("The source helper must retain the known size and control-flow guard")
    updated = updated.replace(line, f"  exact_hash /dev/block/by-name/vbmeta_system 16 {targets['vbmeta_system']}\n".encode())
    requested = f"  [ \"$(getprop ro.twrp.version)\" = '{VERSION}' ] || fail 'unexpected TWRP build'\n".encode()
    updated = updated.replace(b"check)\n", b"check)\n" + requested)
    delta = len(data) - len(updated)
    if delta < 2 or updated.count(b"  size_check /dev/block/by-name/super ") != 1:
        raise ValueError("The new TWRP-only helper does not fit while retaining the super geometry guard")
    patched = updated + b"#" + b" " * (delta - 2) + b"\n"
    subprocess.run(["sh", "-n"], input=patched, check=True)
    return patched


def layout(infos):
    return {i.filename: (i.header_offset, i.file_size, i.compress_size, i.compress_type, i.flag_bits, i.extra,
                         None if i.filename == HELPER else i.CRC) for i in infos}


def plan(archive, receipt, proof, installed, attempt, cert, recovery):
    if (archive.name != ARCHIVE or proof["archive_sha256"] != ORIGINAL_SHA or proof["archive"] != archive.name
            or proof["archive_bytes"] != archive.stat().st_size or receipt["installer_revision"] != 4
            or receipt["vbmeta_flags"] != 2 or receipt["scope"] != "owner-unlocked-legacy-c2-rc3"
            or sha(SIGN["cert_der"](cert)) != OWNER or proof["owner_certificate_sha256_der"] != OWNER):
        raise ValueError("The staging copy must be pinned to the exact original owner-signed RC3 archive")
    if (not installed["owner_signature_accepted"] or not installed["logical_readbacks_reached"]
            or not installed["boot_partition_hashes_match"] or installed["installer_revision"] != 4
            or installed["signed_prefix_sha256"] != receipt["signer"]["signed_prefix_sha256"]
            or attempt["installed_archive_sha256"] != ORIGINAL_SHA or attempt["status"] != "returned_to_download_mode"):
        raise ValueError("The actual RC3 installation and subsequent Download Mode receipt are required")
    parts = receipt["partitions"]
    targets = dict(STOCK_C2, **recovery)
    audit = read(HERE.parent / "first-boot-audit/booted-control-container-delta.json")
    for name in ("boot", "vendor_boot", "dtbo", "vbmeta_system"):
        measured = installed["physical_partitions"][name]
        if not measured["match"] or measured["actual"] != parts[name]["sha256"]:
            raise ValueError(f"The measured installed RC3 {name} was not verified")
        if name != "vbmeta_system" and audit["partitions"][name]["stock_c2"]["partition_sha256"] != STOCK_C2[name]:
            raise ValueError(f"The exact canonical C2 input for {name} differs from the stock audit")
    if parts["vbmeta_system"]["sha256"] != STOCK_C2["vbmeta_system"]:
        raise ValueError("The retained RC3 names a different Samsung-signed C2 vbmeta_system")
    with ZipFile(archive) as source:
        if (len(source.infolist()) != 54 or source.read("META-INF/com/android/otacert") != cert.read_bytes()
                or json.loads(source.read("p3s-image-manifest.json"))["partitions"] != parts):
            raise ValueError("The exact preserved RC3 partition manifest is required")
        original = source.read(HELPER)
        revised = helper_for_twrp(original, targets)
        info = source.getinfo(HELPER)
        local, position = TOOLS["local_entry"](source, info, original)
        central = TOOLS["central_crc_offsets"](source, {HELPER})[HELPER]
        crc = struct.pack("<I", binascii.crc32(revised))
        edits = [(position, original, revised), (*local, crc), (*central, crc)]
        old_layout = layout(source.infolist())
        signed_end = receipt["signer"]["signed_bytes"]
        source.fp.seek(signed_end - 20)
        tail = source.fp.read()
        if not tail.startswith(b"PK\x05\x06") or tail[20:] != struct.pack("<H", len(source.comment)) + source.comment:
            raise ValueError("The original RC3 signed end record differs from the receipt")
        if any(offset + len(old) > signed_end - 20 or len(old) != len(new) for offset, old, new in edits):
            raise ValueError("A proposed RC3 patch would change the signed layout")
    return edits, tail, signed_end, old_layout, targets, sha(revised)


def restore(journal):
    data = read(journal)
    staged, original = (Path(data[name]) for name in ("staged", "original"))
    if original.exists() or original.name != ARCHIVE or not staged.is_file():
        raise ValueError("There is no interrupted RC3 staging copy available for recovery")
    with staged.open("r+b") as stream:
        for position, previous in data["restore_ranges"]:
            stream.seek(position)
            stream.write(base64.b64decode(previous))
        stream.truncate(data["original_bytes"])
        stream.flush()
        os.fsync(stream.fileno())
    with staged.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ORIGINAL_SHA:
            raise ValueError("The restored staging copy does not reproduce the original signed RC3")
    staged.replace(original)


def apply(archive, certificate, receipt, prepared, work, key, output, proof_file):
    edits, tail, signed_end, earlier_layout, targets, helper_sha = prepared
    destinations = (output, output.with_suffix(".zip.receipt.json"), proof_file)
    if (output.name != DERIVATIVE or any(path.exists() for path in destinations)
            or any(not path.resolve().is_relative_to(RELEASES.resolve())
                   for path in (archive, work, output, proof_file)) or archive.is_symlink()
            or len({path.stat().st_dev for path in (archive, work, output.parent, proof_file.parent)}) != 1):
        raise ValueError("Use the separate D-volume RC3 staging copy and unused D-volume output paths")
    original = VERIFY(archive, certificate)
    if original["archive_sha256"] != ORIGINAL_SHA:
        raise ValueError("Independent owner CMS input verification did not match the immutable RC3 artifact")
    if subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout"]) != subprocess.check_output(
            ["openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"]):
        raise ValueError("The private signing key does not match the exact owner certificate")
    staged = work / "rc3-twrp-pending.zip"
    pending_receipt = staged.with_suffix(".zip.receipt.json")
    pending_proof = work / "rc3-twrp-pending-verification.json"
    journal = work / "rc3-original-guard-journal.json"
    if any(path.exists() for path in (staged, pending_receipt, pending_proof, journal)):
        raise FileExistsError("Use a new isolated TWRP package transaction directory")
    with journal.open("x") as stream:
        data = {"original": str(archive.resolve()), "staged": str(staged.resolve()),
                "original_bytes": original["archive_bytes"],
                "restore_ranges": [[offset, base64.b64encode(old).decode()]
                                   for offset, old in [(start, before) for start, before, _ in edits] +
                                   [(signed_end - 20, tail)]]}
        json.dump(data, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    archive.rename(staged)
    published = []
    try:
        with staged.open("r+b") as stream:
            for position, old, new in edits:
                stream.seek(position)
                if stream.read(len(old)) != old:
                    raise ValueError("A guarded RC3 archive entry changed during staging")
                stream.seek(position)
                stream.write(new)
            stream.seek(signed_end)
            stream.write(b"\0\0")
            stream.truncate()
        with ZipFile(staged) as check:
            if layout(check.infolist()) != earlier_layout or sha(check.read(HELPER)) != helper_sha:
                raise ValueError("Unchanged contents or the TWRP-only helper failed exact archive readback")
        metadata = {"installer_revision": 4, "recovery_flavor": "twrp", "twrp_version": VERSION,
                    "source_rc3_archive_sha256": ORIGINAL_SHA, "twrp_reference_sha256": TWRP_SOURCE,
                    "recovery_guard_sha256": helper_sha, "expected_before_writes": targets,
                    "starting_state": "clean C2 stock with exact owner TWRP bootstrap",
                    "normal_boot_verified": False}
        final_receipt = dict(receipt, signer=SIGN["sign_zip"](staged, key, certificate), **metadata)
        pending_receipt.write_text(json.dumps(final_receipt, indent=2) + "\n")
        checked = VERIFY(staged, certificate)
        checked.update(metadata, archive=output.name)
        pending_proof.write_text(json.dumps(checked, indent=2) + "\n")
        for pending, final in ((pending_receipt, destinations[1]), (pending_proof, proof_file)):
            pending.replace(final)
            published.append(final)
        staged.replace(output)
    except BaseException:
        if staged.exists():
            restore(journal)
            for path in published:
                path.unlink(missing_ok=True)
        raise
    print(f"{checked['archive_sha256']}  {output.name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "rc3_signature_proof", "rc3_live_install", "rc3_first_boot", "twrp_bootstrap_receipt",
                 "twrp_recovery", "twrp_vbmeta", "recovery_sha256", "vbmeta_sha256", "owner_certificate"):
        parser.add_argument(name, type=Path if not name.endswith("sha256") else str, nargs="?")
    parser.add_argument("--apply", type=Path, nargs=4, metavar=("STAGE", "OWNER_KEY", "TWRP_ZIP", "TWRP_PROOF"))
    parser.add_argument("--restore", type=Path)
    args = parser.parse_args()
    if args.restore:
        restore(args.restore)
        return
    if not all(value for key, value in vars(args).items() if key not in {"apply", "restore"}):
        parser.error("Supply the exact RC3 receipts, TWRP bootstrap artifacts and independently pinned digests")
    receipt = read(args.archive.with_suffix(".zip.receipt.json"))
    recovery = bootstrap(args.twrp_bootstrap_receipt, args.twrp_recovery, args.twrp_vbmeta, args.recovery_sha256,
                         args.vbmeta_sha256, args.owner_certificate)
    prepared = plan(args.archive, receipt, read(args.rc3_signature_proof), read(args.rc3_live_install),
                    read(args.rc3_first_boot), args.owner_certificate, recovery)
    print(f"Validated three fixed-length ZIP edits across all 54 entries. TWRP guard SHA-256 {prepared[-1]}.",
          flush=True)
    if args.apply:
        apply(args.archive, args.owner_certificate, receipt, prepared, *args.apply)


if __name__ == "__main__":
    main()
