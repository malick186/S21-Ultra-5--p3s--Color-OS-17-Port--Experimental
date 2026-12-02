#!/usr/bin/env python3
"""Prepare a signed RC4 from RC3 with an independent exact RC3 copy kept intact."""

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
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
R3 = runpy.run_path(str(HERE / "stage-rc3-release.py"))
R3_TWRP = runpy.run_path(str(HERE / "derive-rc3-twrp.py"))
BUILD = R3["BUILD"]
VERIFY = R3["VERIFY"]
SIGN = R3["SIGN"]
ZIP_TOOLS = R3["TOOLS"]
ARCHIVE = R3["RC3_NAME"]
ARCHIVE_SHA = R3_TWRP["ORIGINAL_SHA"]
BASE_SCOPE = R3["SCOPE"]
NEW_SCOPE = "owner-unlocked-legacy-c2-rc4"
NEW_ARCHIVE = "SM-G998B-ColorOS-17.0.1.203-RC4-owner-signed.zip"
EXPECTED_HELPER = R3_TWRP["HELPER_SHA"]
CERT_SHA = R3["OWNER"]
EXPECTED_V4_POLICY = "2411de0f3f6e7e394d245e1d7b1d9e1448c09c22b65d0f16266ce59629cbdd85"
EXPECTED_RC3_KERNEL = "990c62d2914db89808da0c87bb95ea4fa643424bc851198d07a25dd3551d5296"
RELEASES = R3_TWRP["RELEASES"]
OUTPUTS = HERE.parents[2] / "outputs"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def checked_inputs(boot_image, boot_proof_path, avbtool):
    boot_proof = load(boot_proof_path)
    boot, evidence = R3["read_boot"](boot_image, boot_proof, avbtool)
    kernel_size = struct.unpack_from("<I", boot, 8)[0]
    kernel = boot[4096:4096 + kernel_size]
    config = gzip.decompress(kernel[kernel.index(b"IKCFG_ST") + 8:kernel.index(b"IKCFG_ED")]).decode()
    ksu_enabled = re.search(r"(?m)^CONFIG_(?:KSU|KSU_[^=]+|SUSFS[^=]*)=[ym]$", config) is not None
    if boot_proof.get("ksu_susfs_disabled") is True and ksu_enabled:
        raise ValueError("The BOOT proof says KernelSU/SUSFS are disabled but embedded IKCONFIG disagrees")
    evidence["ksu_susfs_enabled"] = ksu_enabled
    if evidence["kernel_sha256"] != EXPECTED_RC3_KERNEL:
        policy_path = boot_proof_path.parent / boot_proof["kernel_v4_compatibility_receipt"]
        policy = load(policy_path)
        gates = ("netlink_xperm_verified", "functionfs_seclabel_verified", "p3s_early_module_crcs_verified")
        if (policy["kernel_sha256"] != evidence["kernel_sha256"]
                or policy["strict_policy_sha256"] != EXPECTED_V4_POLICY
                or not all(policy.get(name) is True for name in gates)):
            raise ValueError("The new linked kernel must have matching host V4 capability and p3s module evidence")
        evidence["kernel_v4_compatibility_receipt_sha256"] = sha(policy_path.read_bytes())
    return boot, evidence, boot_proof.get("paired_physical", {})


def signed_leaf(name, candidate, old, tools, compare):
    first, second = [compare["read_container"](image, tools, name) for image in (old, candidate)]
    fields = ("key_sha256", "algorithm_type", "flags", "rollback_index", "required_libavb")
    if (len(old) != len(candidate) or any(first[field] != second[field] for field in fields)
            or not second["authenticated_signature_verified"] or not second["footer"]["signed_raw_hash_verified"]):
        raise ValueError(f"The optional {name} must have matching historical signing and full PIT geometry")
    return first, second


def vendor_dependencies(image, reference):
    ramdisk = reference["section"](image)
    cpio = reference["uncompressed"](ramdisk)[1]
    modules = {name: (mode, sha(payload)) for name, mode, payload in reference["entries"](cpio)
               if name.startswith("lib/modules/")}
    page = struct.unpack_from("<I", image, 12)[0]
    start = page + reference["aligned"](len(ramdisk), page)
    count = struct.unpack_from("<I", image, 2100)[0]
    return modules, sha(image[start:start + count])


def paired_image(name, record, boot_evidence, previous, plan_dir, avb, compare):
    candidate = (plan_dir / record["path"]).read_bytes()
    if record["sha256"] != sha(candidate) or record["kernel_sha256"] != boot_evidence["kernel_sha256"]:
        raise ValueError(f"The {name} source bytes or exact paired kernel SHA changed")
    old, new = signed_leaf(name, candidate, previous, avb, compare)
    report = {"sha256": record["sha256"], "bytes": len(candidate),
              "paired_kernel_sha256": record["kernel_sha256"]}
    reference = runpy.run_path(str(HERE.parent / "overlay-build/inspect-p3s-boot-reference.py"))
    if name == "vendor_boot":
        original = vendor_dependencies(previous, reference)
        if vendor_dependencies(candidate, reference) != original:
            raise ValueError("An optional vendor_boot must retain the working p3s DTB and every early module byte")
        report["early_modules_and_dtb_unchanged"] = True
        return candidate, report
    parse = runpy.run_path(str(HERE / "compare-dtbo.py"))
    symbols = runpy.run_path(str(HERE / "match-dtbo-to-kernel.py"))
    measured = compare["compare_dtbo"](previous, candidate, {"dtbo": {"booted_control": old, "failed_owner": new}},
                                       parse, symbols)
    if (not measured["metadata_offsets_equal"] or measured["failed_owner_signed_bytes_beyond_declared_table"]
            or new["footer"]["original_image_bytes"] != measured["table_declared_bytes"]):
        raise ValueError("Optional DTBO must match the working table extent and standard AVB alignment")
    system_map = plan_dir / record["system_map"]
    if sha(system_map.read_bytes()) != record["system_map_sha256"]:
        raise ValueError("The DTBO-linked System.map changed")
    current = symbols["symbol_map"](system_map)
    for overlay in parse["table"](candidate)[1]:
        properties = parse["properties"](overlay)
        if any(properties[key] != current[link] for key, link in symbols["FIELDS"].items()):
            raise ValueError("Optional DTBO debug properties do not match the verified linked kernel")
    report["linked_debug_values_only"] = True
    return candidate, report


def layout(infos, changed):
    return {i.filename: (i.header_offset, i.file_size, i.compress_size, i.compress_type, i.flag_bits, i.extra,
                         i.comment, None if i.filename in changed else i.CRC) for i in infos}


def prepare(archive, original, proof, cert, boot, evidence, paired, plan_dir, avbtool):
    if (archive.name != ARCHIVE or proof["archive_sha256"] != ARCHIVE_SHA or proof["archive"] != archive.name
            or proof["archive_bytes"] != archive.stat().st_size or original["scope"] != BASE_SCOPE
            or original["installer_revision"] != 4 or original["vbmeta_flags"] != 2
            or original["signer"]["certificate_sha256"] != CERT_SHA or sha(SIGN["cert_der"](cert)) != CERT_SHA):
        raise ValueError("The archive clone is not tied to the exact published RC3 and owner certificate")
    if set(paired) - {"dtbo", "vendor_boot"}:
        raise ValueError("Only proven paired p3s DTBO or vendor_boot replacements are supported")
    compare = runpy.run_path(str(HERE.parent / "first-boot-audit/Compare-BootContainers.py"))
    avb = runpy.run_path(str(avbtool)) if paired else {}
    manifest_name, updater_name, helper_name = (R3[name] for name in ("MANIFEST", "UPDATER", "HELPER"))
    partitions = dict(original["partitions"])
    reports = {"boot": evidence}
    replacements, patches = {}, []
    with ZipFile(archive) as package:
        manifest = package.read(manifest_name)
        updater = package.read(updater_name)
        helper = package.read(helper_name)
        if (len(package.infolist()) != 54 or sha(helper) != EXPECTED_HELPER or len(partitions) != 18
                or json.loads(manifest) != {"scope": BASE_SCOPE, "partitions": partitions}
                or package.read("META-INF/com/android/otacert") != cert.read_bytes()
                or updater.count(b"assert(block_image_update(") != 13
                or updater.count(b'") == "0" || abort("Partition readback failed");') != 18
                or b"format(" in updater or "recovery.img" in package.namelist()):
            raise ValueError("The uncloned RC3 section does not preserve its exact guards and checked writes")
        revised_updater, revised_manifest = updater, manifest
        for name in ("boot", *paired):
            member = f"{name}.img"
            previous = package.read(member)
            record = partitions[name]
            if sha(previous) != record["sha256"] or len(previous) != record["bytes"]:
                raise ValueError(f"The original {name} differs from the signed RC3 manifest")
            replacement = boot
            if name != "boot":
                replacement, reports[name] = paired_image(name, paired[name], evidence, previous, plan_dir, avb, compare)
            old_hash, new_hash = record["sha256"].encode(), reports[name]["sha256"].encode()
            if (old_hash == new_hash or revised_updater.count(old_hash) != 1 or revised_manifest.count(old_hash) != 1
                    or len(previous) != len(replacement)):
                raise ValueError(f"The proposed {name} cannot replace one exact payload and its two digest fields")
            revised_updater = revised_updater.replace(old_hash, new_hash)
            revised_manifest = revised_manifest.replace(old_hash, new_hash)
            partitions[name] = {"bytes": len(replacement), "sha256": reports[name]["sha256"]}
            replacements[member] = (previous, replacement)
        replacements[manifest_name] = (manifest, revised_manifest.replace(BASE_SCOPE.encode(), NEW_SCOPE.encode()))
        replacements[updater_name] = (updater, revised_updater)
        central = ZIP_TOOLS["central_crc_offsets"](package, replacements.keys())
        for name, (before, after) in replacements.items():
            if len(before) != len(after):
                raise ValueError(f"The {name} mutation changes a local stored offset")
            local, offset = R3["stored_zip_local"](package, package.getinfo(name))
            crc = struct.pack("<I", binascii.crc32(after))
            patches.extend(((offset, before, after), (*local, crc), (*central[name], crc)))
        signed_end = original["signer"]["signed_bytes"]
        package.fp.seek(signed_end - 20)
        tail = package.fp.read()
        if not tail.startswith(b"PK\x05\x06") or tail[20:] != struct.pack("<H", len(package.comment)) + package.comment:
            raise ValueError("The original signed Zip64 end record changed")
        end = 0
        for offset, before, _ in sorted(patches):
            if offset < end or offset + len(before) > signed_end - 20:
                raise ValueError("Replacement ranges overlap or touch the signed end record")
            end = offset + len(before)
        previous_layout = layout(package.infolist(), replacements.keys())
    return patches, signed_end, tail, previous_layout, set(replacements), partitions, reports


def restore(journal):
    state = load(journal)
    previous, stage, backup = (Path(state[key]) for key in ("original", "staged", "backup"))
    if previous.exists() or previous.name != ARCHIVE or not stage.is_file():
        raise ValueError("No interrupted RC4 staging operation is available")
    with backup.open("rb") as source, stage.open("r+b") as target:
        for position, length in state["ranges"]:
            data = source.read(length)
            if len(data) != length:
                raise ValueError("The RC3 preimage is incomplete")
            target.seek(position)
            target.write(data)
        target.truncate(state["size"])
        target.flush()
        os.fsync(target.fileno())
    with stage.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ARCHIVE_SHA:
            raise ValueError("The journal does not reconstruct the exact original RC3 clone")
    stage.replace(previous)


def independent_copy(archive, stage_dir, output, proof_output, preserved):
    paths = (archive, stage_dir, output, proof_output)
    if any(path.is_symlink() for path in paths) or len({
            path.stat().st_dev for path in (archive, stage_dir, output.parent, proof_output.parent)}) != 1:
        raise ValueError("The transaction needs one allocation volume and regular, explicit paths")
    if preserved is None:
        if any(not path.resolve().is_relative_to(RELEASES.resolve()) for path in paths):
            raise ValueError("A D-volume source clone and output are required unless preserving RC3 separately")
        return None
    if (archive.resolve() != (OUTPUTS / ARCHIVE).resolve() or output.parent.resolve() != OUTPUTS.resolve()
            or proof_output.parent.resolve() != OUTPUTS.resolve() or not stage_dir.resolve().is_relative_to(
                HERE.parent.resolve())
            or not any(preserved.resolve().is_relative_to(root.resolve()) for root in
                       (RELEASES, RELEASES.parent / "backups")) or preserved.name != ARCHIVE
            or preserved.is_symlink() or preserved.stat().st_dev == archive.stat().st_dev
            or preserved.with_suffix(".zip.receipt.json").read_bytes()
            != archive.with_suffix(".zip.receipt.json").read_bytes()):
        raise ValueError("Publishing to C requires the exact independent D-volume RC3 backup and receipt")
    with preserved.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ARCHIVE_SHA:
            raise ValueError("The independent D-volume backup differs from the exact original RC3")
    return {"archive": str(preserved.resolve()), "archive_sha256": ARCHIVE_SHA, "different_volume": True}


def publish(archive, cert, old, prepared, stage_dir, key, output, proof_output, preserved=None):
    patches, signed_end, tail, baseline, changed, partitions, reports = prepared
    output_receipt = output.with_suffix(".zip.receipt.json")
    destinations = (output, output_receipt, proof_output)
    if output.name != NEW_ARCHIVE or any(path.exists() for path in destinations):
        raise ValueError("Use new, unused RC4 output paths")
    preserved_receipt = independent_copy(archive, stage_dir, output, proof_output, preserved)
    if VERIFY(archive, cert)["archive_sha256"] != ARCHIVE_SHA:
        raise ValueError("The staged RC3 failed incoming independent owner CMS verification")
    if subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout"]) != subprocess.check_output(
            ["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"]):
        raise ValueError("The signing key differs from the approved owner certificate")
    stage = stage_dir / "rc4-pending.zip"
    stage_receipt = stage.with_suffix(".zip.receipt.json")
    proof_stage = stage_dir / "rc4-pending-proof.json"
    journal = stage_dir / "rc4-transaction.json"
    backup = stage_dir / "rc3-preimage.bin"
    if any(path.exists() for path in (stage, stage_receipt, proof_stage, journal, backup)):
        raise FileExistsError("Choose a fresh RC4 staging folder")
    original = [(offset, before) for offset, before, _ in patches] + [(signed_end - 20, tail)]
    with backup.open("xb") as stream:
        for _, data in original:
            stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    with journal.open("x") as stream:
        json.dump({"original": str(archive.resolve()), "staged": str(stage.resolve()), "backup": str(backup.resolve()),
                   "size": archive.stat().st_size, "ranges": [(position, len(data)) for position, data in original]}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    archive.rename(stage)
    moved = []
    try:
        with stage.open("r+b") as stream:
            for position, before, after in patches:
                stream.seek(position)
                if stream.read(len(before)) != before:
                    raise ValueError("A source ZIP range changed between preparation and signing")
                stream.seek(position)
                stream.write(after)
            stream.seek(signed_end)
            stream.write(b"\0\0")
            stream.truncate()
        with ZipFile(stage) as result:
            if (layout(result.infolist(), changed) != baseline or sha(result.read(R3["HELPER"])) != EXPECTED_HELPER
                    or json.loads(result.read(R3["MANIFEST"])) != {"scope": NEW_SCOPE, "partitions": partitions}):
                raise ValueError("Archive member layout or unchanged recovery guard failed independent readback")
            for name, report in reports.items():
                if sha(result.read(f"{name}.img")) != report["sha256"]:
                    raise ValueError(f"The signed ZIP readback has different {name} data")
            result.read(R3["UPDATER"])
        metadata = {"installer_revision": 5, "source_rc3_archive_sha256": ARCHIVE_SHA,
                    "unchanged_preflight_helper_sha256": EXPECTED_HELPER, "rc4_boot_delivery": reports,
                    "live_boot_and_selinux_verified": False}
        if preserved_receipt:
            metadata["preserved_rc3_backup"] = preserved_receipt
        receipt = dict(old, scope=NEW_SCOPE, partitions=partitions, signer=SIGN["sign_zip"](stage, key, cert), **metadata)
        stage_receipt.write_text(json.dumps(receipt, indent=2) + "\n")
        proof = VERIFY(stage, cert)
        proof.update(metadata, archive=output.name)
        proof_stage.write_text(json.dumps(proof, indent=2) + "\n")
        for source, destination in ((stage_receipt, output_receipt), (proof_stage, proof_output)):
            source.replace(destination)
            moved.append(destination)
        stage.replace(output)
    except BaseException:
        if stage.exists():
            restore(journal)
            for path in moved:
                path.unlink(missing_ok=True)
        raise
    print(f"{proof['archive_sha256']}  {output.name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source_rc3", "source_proof", "boot", "boot_proof", "avbtool", "owner_certificate"):
        parser.add_argument(name, type=Path, nargs="?")
    parser.add_argument("--apply", type=Path, nargs=4, metavar=("WORK", "OWNER_KEY", "RC4_ZIP", "RC4_PROOF"))
    parser.add_argument("--preserved-rc3", type=Path, help="Exact independent RC3 backup on D for a C transaction")
    parser.add_argument("--restore", type=Path)
    args = parser.parse_args()
    if args.restore:
        restore(args.restore)
        return
    if not all((args.source_rc3, args.source_proof, args.boot, args.boot_proof, args.avbtool, args.owner_certificate)):
        parser.error("Supply the exact RC3 clone, its proof, full BOOT and proof, avbtool and owner certificate")
    old = load(args.source_rc3.with_suffix(".zip.receipt.json"))
    boot, evidence, paired = checked_inputs(args.boot, args.boot_proof, args.avbtool)
    prepared = prepare(args.source_rc3, old, load(args.source_proof), args.owner_certificate, boot, evidence, paired,
                       args.boot_proof.parent, args.avbtool)
    backup = len(prepared[2]) + sum(len(before) for _, before, _ in prepared[0])
    print(f"Prepared RC4 change set for {', '.join(prepared[-1])}. Rollback backup {backup:,} bytes.", flush=True)
    if args.apply:
        publish(args.source_rc3, args.owner_certificate, old, prepared, *args.apply, preserved=args.preserved_rc3)


if __name__ == "__main__":
    main()
