#!/usr/bin/env python3
"""Build an owner-signed RC3 by replacing only BOOT and two bound RC2 metadata entries."""

import argparse
import binascii
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
from zipfile import ZIP_STORED, ZipFile


HERE = Path(__file__).resolve().parent
TOOLS = runpy.run_path(str(HERE / "repair-owner-installer.py"))
BASELINE = runpy.run_path(str(HERE / "rewrite-legacy-release.py"))
SIGN = TOOLS["PACKAGER"]["SIGNING"]
VERIFY = runpy.run_path(str(HERE / "verify-owner-package.py"))["verify"]
BUILD = TOOLS["PACKAGER"]
RC2_NAME = "SM-G998B-ColorOS-17.0.1.203-RC2-owner-signed.zip"
RC3_NAME = "SM-G998B-ColorOS-17.0.1.203-RC3-owner-signed.zip"
RC2_SHA = "0a5f26a7b73d939eece38db06a9f657de02d197bac2548bb691b2c1adb589703"
OWNER = "98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57"
NORMALIZED_C2 = "9d405a0c06e14403bff0a260d51833121877e0812d105eaac99278ebdbc05642"
SCOPE = "owner-unlocked-legacy-c2-rc3"
BOOT_BYTES = 67108864
MANIFEST = "p3s-image-manifest.json"
UPDATER = TOOLS["UPDATER"]
HELPER = TOOLS["HELPER"]
REPLACED = {"boot.img", UPDATER, MANIFEST}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def plain_logical_fstab(ramdisk, reference):
    aliases = {"fstab.exynos2100", "first_stage_ramdisk/fstab.exynos2100"}
    archive = reference["uncompressed"](ramdisk)[1]
    matches = dict((name, data) for name, _, data in reference["entries"](archive) if name in aliases)
    if set(matches) != aliases or len(set(matches.values())) != 1:
        raise ValueError("The two first-stage fstab copies must agree in the generic boot ramdisk")
    data = next(iter(matches.values()))
    partitions = set()
    for line in data.decode().splitlines():
        fields = line.split("#", 1)[0].split()
        if not fields or fields[0] not in BUILD["PARTITIONS"]:
            continue
        flags = fields[4].split(",")
        if (not {"logical", "first_stage_mount"} <= set(flags)
                or any(flag == "avb" or flag.startswith("avb=") for flag in flags)):
            raise ValueError(f"{fields[0]} requires a plain logical first-stage mount")
        partitions.add(fields[0])
    if partitions != set(BUILD["PARTITIONS"]):
        raise ValueError("Expected all thirteen logical partitions in the generic fstab")
    return sha(data)


def read_boot(path, proof, avbtool):
    image = path.read_bytes()
    ramdisk = proof.get("ramdisk", {})
    boot_sha = proof.get("boot_sha256") or proof["physical_images"]["boot"]["sha256"]
    kernel_sha = proof.get("kernel_sha256") or ramdisk["kernel_sha256"]
    if (proof.get("model", ramdisk.get("model")), proof.get("bootloader", ramdisk.get("bootloader"))) != (
        "SM-G998B", "G998BXXSJHZC2",
    ) or len(image) != BOOT_BYTES or sha(image) != boot_sha:
        raise ValueError("The full BOOT does not match the supplied SM-G998B/C2 build proof")
    reference = runpy.run_path(str(HERE.parent / "overlay-build/inspect-p3s-boot-reference.py"))
    ramdisk_bytes = reference["section"](image)
    kernel_size = struct.unpack_from("<I", image, 8)[0]
    kernel = image[4096:4096 + kernel_size]
    if sha(kernel) != kernel_sha or kernel[56:60] != b"ARM\x64":
        raise ValueError("Expected exact uncompressed ARM64 Android v3 kernel bytes")
    start, finish = kernel.find(b"IKCFG_ST"), kernel.find(b"IKCFG_ED")
    if not 0 <= start < finish:
        raise ValueError("The BOOT kernel must contain an independently readable IKCONFIG")
    flags = set(gzip.decompress(kernel[start + 8:finish]).decode().splitlines())
    enforcing = {"CONFIG_SECURITY_SELINUX=y", "CONFIG_SECURITY_SELINUX_ALWAYS_ENFORCE=y",
                 "# CONFIG_SECURITY_SELINUX_DISABLE is not set",
                 "# CONFIG_SECURITY_SELINUX_ALWAYS_PERMISSIVE is not set"}
    if not enforcing <= flags:
        raise ValueError("The BOOT kernel does not force SELinux enforcing in its embedded configuration")
    audit = runpy.run_path(str(HERE.parent / "first-boot-audit/Compare-BootContainers.py"))
    actual = audit["read_container"](image, runpy.run_path(str(avbtool)), "boot")
    control = read_json(HERE.parent / "first-boot-audit/booted-control-container-delta.json")["partitions"][
        "boot"]["booted_control"]
    footer = actual["footer"]
    payload_end = 4096 + reference["aligned"](kernel_size, 4096) + len(ramdisk_bytes)
    fields = ("key_sha256", "algorithm_type", "flags", "rollback_index", "required_libavb")
    if (any(actual[field] != control[field] for field in fields) or not actual["authenticated_signature_verified"]
            or not footer["signed_raw_hash_verified"] or footer["signed_hash_bytes"] != footer["original_image_bytes"]
            or not payload_end <= footer["original_image_bytes"] <= footer["embedded_vbmeta_offset"]):
        raise ValueError("BOOT must use a valid exact historical leaf identity and contain the complete v3 payload")
    report = {"bytes": BOOT_BYTES, "sha256": boot_sha, "kernel_sha256": kernel_sha,
              "ramdisk_sha256": sha(ramdisk_bytes), "kernel_forces_selinux_enforcing": True,
              "embedded_avb_public_key_sha256": actual["key_sha256"]}
    if proof.get("plain_logical_first_stage") is True:
        report["plain_logical_fstab_sha256"] = plain_logical_fstab(ramdisk_bytes, reference)
    return image, report


def member_layout(infos):
    return {i.filename: (i.header_offset, i.file_size, i.compress_size, i.compress_type, i.flag_bits, i.extra,
                         i.comment, None if i.filename in REPLACED else i.CRC) for i in infos}


def stored_zip_local(archive, info):
    stream = archive.fp
    stream.seek(info.header_offset)
    header = stream.read(30)
    flags, codec = struct.unpack_from("<HH", header, 6)
    crc, compressed, raw, name_length, extra_length = struct.unpack_from("<IIIHH", header, 14)
    if (header[:4] != b"PK\x03\x04" or flags & 9 or codec != ZIP_STORED
            or crc != info.CRC or stream.read(name_length) != info.filename.encode()):
        raise ValueError(f"{info.filename} must use the exact editable stored ZIP container")
    extra = stream.read(extra_length)
    if compressed == raw == 0xffffffff:
        if len(extra) != 20 or extra[:4] != b"\x01\x00\x10\x00":
            raise ValueError("Unexpected local Zip64 size encoding")
        raw, compressed = struct.unpack_from("<QQ", extra, 4)
    if raw != info.file_size or compressed != info.compress_size or raw != compressed:
        raise ValueError("Local/central archive lengths are inconsistent")
    return (info.header_offset + 14, header[14:18]), stream.tell()


def prepare(archive, original, signature, certificate, boot, boot_evidence):
    if (archive.name != RC2_NAME or original["installer_revision"] != 3 or original["vbmeta_flags"] != 2
            or original["scope"] != BASELINE["LANE"] or original["signer"]["certificate_sha256"] != OWNER
            or signature["archive"] != RC2_NAME or signature["archive_sha256"] != RC2_SHA
            or signature["archive_bytes"] != archive.stat().st_size
            or original["preflight_boot_guard"]["expected_full_boot_sha256"] != NORMALIZED_C2
            or sha(SIGN["cert_der"](certificate)) != OWNER):
        raise ValueError("This operation requires the exact installed RC2 packaging baseline and approved owner")
    prior_parts = original["partitions"]
    rc2_source = read_json(HERE / "rc2-boot-delivery/package-source-plan.json")
    with ZipFile(archive) as source:
        helper = source.read(HELPER)
        manifest = source.read(MANIFEST)
        if (source.read("META-INF/com/android/otacert") != certificate.read_bytes()
                or source.getinfo(HELPER).CRC != binascii.crc32(helper)
                or json.loads(manifest) != {"scope": original["scope"], "partitions": prior_parts}
                or len(prior_parts) != 18):
            raise ValueError("The signed RC2 installer, identity or physical partition manifest changed")
        for name, expected in rc2_source["expected_bootstrap"].items():
            expected_sha = NORMALIZED_C2 if name == "boot" else expected["sha256"]
            if f"/dev/block/by-name/{name} {expected['bytes']//4096} {expected_sha}".encode() not in helper:
                raise ValueError(f"The live-tested RC2 {name} preflight guard differs from expected bytes")
        for name, digest in BASELINE["COMPANIONS"].items():
            if prior_parts[name]["sha256"] != digest or sha(source.read(f"{name}.img")) != digest:
                raise ValueError(f"Exact last-known {name} bytes are required by RC3")
        old_boot = source.read("boot.img")
        old_sha, new_sha = prior_parts["boot"]["sha256"], boot_evidence["sha256"]
        updater = source.read(UPDATER)
        writes = re.findall(rb'package_extract_file\("([^"]+\.img)", "/dev/block/by-name/([^"]+)"\)', updater)
        if (sha(old_boot) != old_sha or new_sha == old_sha or updater.count(old_sha.encode()) != 1
                or manifest.count(old_sha.encode()) != 1 or manifest.count(BASELINE["LANE"].encode()) != 1
                or updater.count(b"assert(block_image_update(") != 13
                or updater.count(b'") == "0" || abort("Partition readback failed");') != 18
                or [part.decode() for _, part in writes] != list(BUILD["PHYSICAL_ORDER"])
                or b"format(" in updater or "recovery.img" in source.namelist()):
            raise ValueError("The old logical or readback sequence differs, or the proposed BOOT is unchanged")
        new_manifest = manifest.replace(old_sha.encode(), new_sha.encode()).replace(
            BASELINE["LANE"].encode(), SCOPE.encode())
        new_updater = updater.replace(old_sha.encode(), new_sha.encode())
        replacement = {"boot.img": (old_boot, boot), UPDATER: (updater, new_updater),
                       MANIFEST: (manifest, new_manifest)}
        central = TOOLS["central_crc_offsets"](source, REPLACED)
        patches = []
        for name, (old, new) in replacement.items():
            if len(old) != len(new):
                raise ValueError(f"Repair cannot change the stored length of {name}")
            local, start = stored_zip_local(source, source.getinfo(name))
            crc = struct.pack("<I", binascii.crc32(new))
            patches.extend(((start, old, new), (*local, crc), (*central[name], crc)))
        signed_end = original["signer"]["signed_bytes"]
        source.fp.seek(signed_end - 20)
        tail = source.fp.read()
        if not tail.startswith(b"PK\x05\x06") or tail[20:] != struct.pack("<H", len(source.comment)) + source.comment:
            raise ValueError("The authenticated RC2 ZIP end record changed")
        last = 0
        for offset, old, new in sorted(patches):
            if offset < last or len(old) != len(new) or offset + len(old) > signed_end - 20:
                raise ValueError("RC3 repair ranges overlap or cross the signed end record")
            last = offset + len(old)
        layout = member_layout(source.infolist())
    new_parts = dict(prior_parts, boot={"bytes": BOOT_BYTES, "sha256": new_sha})
    return patches, signed_end, tail, layout, new_parts, sha(helper)


def restore(journal):
    record = read_json(journal)
    stage, archive, backup = (Path(record[key]) for key in ("staged_archive", "source_archive", "backup"))
    if archive.exists() or archive.name != RC2_NAME or not stage.is_file():
        raise ValueError("No interrupted RC3 transaction is available for RC2 restoration")
    with backup.open("rb") as source, stage.open("r+b") as restored:
        for offset, length in record["ranges"]:
            previous = source.read(length)
            if len(previous) != length:
                raise ValueError("Incomplete backup")
            restored.seek(offset)
            restored.write(previous)
        restored.truncate(record["original_bytes"])
        restored.flush()
        os.fsync(restored.fileno())
    with stage.open("rb") as restored:
        if hashlib.file_digest(restored, "sha256").hexdigest() != RC2_SHA:
            raise ValueError("The checksum-bound RC2 backup did not reconstruct the original archive")
    stage.replace(archive)


def apply(archive, certificate, original, prepared, boot_evidence, work, key, output, proof_output):
    patches, signed_end, tail, layout, partitions, helper_sha = prepared
    receipt_output = output.with_suffix(".zip.receipt.json")
    if (output.name != RC3_NAME or any(path.exists() for path in (output, receipt_output, proof_output))
            or len({path.stat().st_dev for path in (archive, work, output.parent, proof_output.parent)}) != 1):
        raise ValueError("Choose unused RC3 output names and same-volume staging")
    if subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout"]) != subprocess.check_output(
            ["openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"]):
        raise ValueError("The selected signing identity differs from the approved owner certificate")
    if VERIFY(archive, certificate)["archive_sha256"] != RC2_SHA:
        raise ValueError("Incoming owner CMS/whole-file RC2 proof did not match")
    staged = work / "rc3-pending.zip"
    staged_receipt = staged.with_suffix(".zip.receipt.json")
    staged_proof = work / "rc3-pending-verification.json"
    backup = work / "rc2-byte-range-backup.bin"
    journal = work / "rc2-transaction.json"
    if any(path.exists() for path in (staged, staged_receipt, staged_proof, backup, journal)):
        raise FileExistsError("Choose a fresh same-volume RC3 staging directory")
    with backup.open("xb") as file:
        for _, old, _ in patches:
            file.write(old)
        file.write(tail)
        file.flush()
        os.fsync(file.fileno())
    ranges = [(offset, len(old)) for offset, old, _ in patches] + [(signed_end - 20, len(tail))]
    with journal.open("x") as file:
        json.dump({"source_archive": str(archive.resolve()), "staged_archive": str(staged.resolve()),
                   "original_bytes": archive.stat().st_size, "backup": str(backup.resolve()), "ranges": ranges}, file)
        file.flush()
        os.fsync(file.fileno())
    archive.rename(staged)
    published_receipt = False
    published_proof = False
    try:
        with staged.open("r+b") as file:
            for position, before, after in patches:
                file.seek(position)
                if file.read(len(before)) != before:
                    raise ValueError("RC2 source data changed after binding the patch")
                file.seek(position)
                file.write(after)
            file.seek(signed_end)
            file.write(b"\0\0")
            file.truncate()
        with ZipFile(staged) as check:
            if (member_layout(check.infolist()) != layout or sha(check.read(HELPER)) != helper_sha
                    or sha(check.read("boot.img")) != boot_evidence["sha256"]
                    or json.loads(check.read(MANIFEST)) != {"scope": SCOPE, "partitions": partitions}):
                raise ValueError("The unchanged members, guarded preflight and new BOOT failed exact readback")
            check.read(UPDATER)
        signing = SIGN["sign_zip"](staged, key, certificate)
        receipt = dict(original, scope=SCOPE, installer_revision=4, signer=signing, partitions=partitions,
                       rc3_boot_delivery=boot_evidence, rc2_source_archive_sha256=RC2_SHA,
                       rc2_preflight_helper_sha256=helper_sha)
        staged_receipt.write_text(json.dumps(receipt, indent=2) + "\n")
        checked = VERIFY(staged, certificate)
        checked.update(archive=output.name, installer_revision=4, rc2_source_archive_sha256=RC2_SHA,
                       rc2_preflight_helper_sha256=helper_sha, rc3_boot_delivery=boot_evidence,
                       live_boot_and_enforcement_verified=False)
        staged_proof.write_text(json.dumps(checked, indent=2) + "\n")
        staged_receipt.replace(receipt_output)
        published_receipt = True
        staged_proof.replace(proof_output)
        published_proof = True
        staged.replace(output)
    except BaseException:
        if staged.exists():
            restore(journal)
            if published_receipt:
                receipt_output.unlink()
            if published_proof:
                proof_output.unlink()
        raise
    print(f"{checked['archive_sha256']}  {output.name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("rc2_zip", "rc2_signature_proof", "boot_img", "boot_proof", "avbtool", "owner_certificate"):
        parser.add_argument(name, type=Path, nargs="?")
    parser.add_argument("--apply", type=Path, nargs=4, metavar=("WORK", "OWNER_KEY", "RC3_ZIP", "RC3_PROOF"))
    parser.add_argument("--restore", type=Path)
    args = parser.parse_args()
    if args.restore:
        restore(args.restore)
        return
    if not all((args.rc2_zip, args.rc2_signature_proof, args.boot_img, args.boot_proof, args.avbtool, args.owner_certificate)):
        parser.error("Supply the exact RC2 files, full BOOT and its evidence, AOSP avbtool and the owner certificate")
    original = read_json(args.rc2_zip.with_suffix(".zip.receipt.json"))
    boot, evidence = read_boot(args.boot_img, read_json(args.boot_proof), args.avbtool)
    prepared = prepare(args.rc2_zip, original, read_json(args.rc2_signature_proof), args.owner_certificate, boot, evidence)
    backup_bytes = sum(len(old) for _, old, _ in prepared[0]) + len(prepared[2])
    print(f"Validated RC3 shape and unchanged RC2 guard. Backup size {backup_bytes:,} bytes.", flush=True)
    if args.apply:
        apply(args.rc2_zip, args.owner_certificate, original, prepared, evidence, *args.apply)


if __name__ == "__main__":
    main()
