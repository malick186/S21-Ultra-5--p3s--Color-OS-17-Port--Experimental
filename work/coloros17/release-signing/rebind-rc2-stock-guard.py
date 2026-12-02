#!/usr/bin/env python3
"""Re-sign only the RC2 preflight's exact recovery-normalized stock BOOT guard."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
TOOLS = runpy.run_path(str(HERE / "repair-owner-installer.py"))
SIGNING = TOOLS["PACKAGER"]["SIGNING"]
VERIFY = runpy.run_path(str(HERE / "verify-owner-package.py"))["verify"]
ARCHIVE = "SM-G998B-ColorOS-17.0.1.203-RC2-owner-signed.zip"
ORIGINAL_ZIP_SHA = "c84e462d5d9e98c3d9f5965bac08fbc664569f1756468c1509294538fc3062a0"
OEM = "28818995d6c3060df19602a0104c2c7dac9861f31f2620f9dab8466e6cdf51a1"
NORMALIZED = "9d405a0c06e14403bff0a260d51833121877e0812d105eaac99278ebdbc05642"
OWNER = "98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57"
SCOPE = "owner-unlocked-legacy-c2-rc2"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def image_evidence(path, historical):
    live = path.read_bytes()
    evidence = historical.read_text(encoding="utf-8-sig")
    if (len(live) != 67108864 or sha(live) != NORMALIZED
            or f"{NORMALIZED}  /dev/block/by-name/boot" not in evidence
            or "ro.boot.em.model=SM-G998B" not in evidence or "ro.boot.bootloader=G998BXXSJHZC2" not in evidence):
        raise ValueError("Normalized boot differs from its complete current and historical C2 readbacks")
    project = HERE.parent
    stock_ap, = (project / "firmware/stock/verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    with tarfile.open(stock_ap) as source:
        with source.extractfile("boot.img.lz4") as entry:
            stock = subprocess.check_output(["lz4", "-dc"], input=entry.read())
    if len(stock) != len(live) or sha(stock) != OEM:
        raise ValueError("The Samsung source mismatch is outside the original C2 manifest")
    codec = runpy.run_path(str(project / "overlay-build/inspect-p3s-boot-reference.py"))
    kernel_size = struct.unpack_from("<I", stock, 8)[0]
    stock_kernel = stock[4096:4096 + kernel_size]
    stock_cpio, live_cpio = (codec["uncompressed"](codec["section"](image))[1] for image in (stock, live))
    changed = [i for i, (a, b) in enumerate(zip(stock[:4096], live[:4096], strict=True)) if a != b]
    footer_a = struct.unpack_from(">3Q", stock, len(stock) - 52)
    footer_b = struct.unpack_from(">3Q", live, len(live) - 52)
    if (live[4096:4096 + kernel_size] != stock_kernel or live_cpio != stock_cpio or changed != [12, 13]
            or footer_a != (30180128, 30183424, 2112) or footer_b != (30179344, 30183424, 2112)
            or stock[30183424:30185536] != live[30183424:30185536]):
        raise ValueError("The acquired boot is outside the measured recovery repacking pattern")
    return {"guard_revision": 2, "expected_full_boot_sha256": NORMALIZED, "canonical_stock_sha256": OEM,
            "unchanged_kernel_sha256": sha(stock_kernel), "unchanged_decompressed_ramdisk_sha256": sha(stock_cpio),
            "first_changed_header_bytes": changed, "historical_full_boot_sha256_matches": True}


def layout(infos):
    return {i.filename: (i.header_offset, i.file_size, i.compress_size, i.compress_type, i.flag_bits, i.extra,
                         None if i.filename == TOOLS["HELPER"] else i.CRC) for i in infos}


def plan(archive, receipt, proof, cert):
    if (archive.name != ARCHIVE or receipt["scope"] != SCOPE or receipt["installer_revision"] != 3
            or receipt["vbmeta_flags"] != 2 or proof["archive_sha256"] != ORIGINAL_ZIP_SHA
            or proof["archive_bytes"] != archive.stat().st_size or proof["archive"] != archive.name
            or proof["owner_certificate_sha256_der"] != OWNER or sha(SIGNING["cert_der"](cert)) != OWNER
            or not proof["official_openssl_detached_cms_verified_with_exact_owner_certificate"]):
        raise ValueError("This operation requires the exact original RC2 and pinned owner certificate")
    helper = TOOLS["HELPER"]
    with ZipFile(archive) as package:
        original = package.read(helper)
        needle = f"exact_hash /dev/block/by-name/boot 16384 {OEM}".encode()
        if (original.count(needle) != 1 or original.count(OEM.encode()) != 1
                or package.read("META-INF/com/android/otacert") != cert.read_bytes()):
            raise ValueError("One exact matching stock boot guard and embedded owner certificate are required")
        patched = original.replace(OEM.encode(), NORMALIZED.encode())
        subprocess.run(["sh", "-n"], input=patched, check=True)
        info = package.getinfo(helper)
        local, start = TOOLS["local_entry"](package, info, original)
        central = TOOLS["central_crc_offsets"](package, {helper})[helper]
        digest_pos = start + original.index(OEM.encode())
        crc = struct.pack("<I", TOOLS["binascii"].crc32(patched))
        patches = [(digest_pos, OEM.encode(), NORMALIZED.encode()), (*local, crc), (*central, crc)]
        signed_end = receipt["signer"]["signed_bytes"]
        package.fp.seek(signed_end - 20)
        old_tail = package.fp.read()
        if (len(package.infolist()) != 54 or not old_tail.startswith(b"PK\x05\x06")
                or old_tail[20:] != struct.pack("<H", len(package.comment)) + package.comment
                or any(offset + len(after) > signed_end - 20 for offset, _, after in patches)):
            raise ValueError("Cannot bind the exact original Zip64 layout and signed end record")
        return patches, signed_end, old_tail, layout(package.infolist())


def encode(data):
    return base64.b64encode(data).decode()


def restore(journal):
    data = TOOLS["read_json"](journal)
    staged = Path(data["staged"])
    archive = Path(data["archive"])
    if archive.exists() or archive.name != ARCHIVE or not staged.is_file():
        raise ValueError("No interrupted staged RC2 is available to restore")
    with staged.open("r+b") as stream:
        for position, original in data["patches"]:
            stream.seek(position)
            stream.write(base64.b64decode(original))
        stream.seek(data["signed_end"] - 20)
        stream.write(base64.b64decode(data["tail"]))
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())
    with staged.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ORIGINAL_ZIP_SHA:
            raise ValueError("The staged restoration does not reproduce the original archive")
    for path, content in data["receipts"].items():
        Path(path).write_bytes(base64.b64decode(content))
    staged.replace(archive)


def apply(archive, cert, proof_path, receipt_path, receipt, evidence, changes, directory, key):
    patches, signed_end, tail, original_layout = changes
    if directory.stat().st_dev != archive.stat().st_dev:
        raise ValueError("The repair stage and archive must share one volume")
    public = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout"])
    if public != subprocess.check_output(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"]):
        raise ValueError("The existing signing identity differs from the exact owner certificate")
    before = VERIFY(archive, cert)
    if before["archive_sha256"] != ORIGINAL_ZIP_SHA:
        raise ValueError("Incoming independent owner CMS verification did not reproduce the original archive")
    staged = directory / "guard-rebind-pending.zip"
    staged_receipt = staged.with_suffix(".zip.receipt.json")
    new_proof = directory / "guard-rebind-new-proof.json"
    journal = directory / "stock-boot-guard-original.json"
    if any(path.exists() for path in (staged, staged_receipt, new_proof, journal)):
        raise FileExistsError("Choose a fresh RC2 guard rebind staging directory")
    with journal.open("x") as log:
        json.dump({"archive": str(archive.resolve()), "staged": str(staged.resolve()),
                   "signed_end": signed_end, "tail": encode(tail),
                   "patches": [[position, encode(old)] for position, old, _ in patches],
                   "receipts": {str(path.resolve()): encode(path.read_bytes()) for path in (receipt_path, proof_path)}},
                  log, indent=2)
        log.flush()
        os.fsync(log.fileno())
    archive.rename(staged)
    try:
        with staged.open("r+b") as stream:
            for position, old, new in patches:
                stream.seek(position)
                if stream.read(len(old)) != old:
                    raise ValueError("A prepared RC2 replacement changed before patching")
                stream.seek(position)
                stream.write(new)
            stream.seek(signed_end)
            stream.write(b"\0\0")
            stream.truncate()
        with ZipFile(staged) as readback:
            if layout(readback.infolist()) != original_layout or NORMALIZED.encode() not in readback.read(TOOLS["HELPER"]):
                raise ValueError("ZIP layout or exact normalized stock guard failed readback")
        receipt["signer"] = SIGNING["sign_zip"](staged, key, cert)
        receipt["preflight_boot_guard"] = evidence
        staged_receipt.write_text(json.dumps(receipt, indent=2) + "\n")
        checked = VERIFY(staged, cert)
        checked.update(archive=archive.name, installer_revision=3, inherited_logical_prefix_sha256=receipt[
            "inherited_logical_prefix_sha256"], preflight_boot_guard=evidence, supersedes_archive_sha256=ORIGINAL_ZIP_SHA)
        new_proof.write_text(json.dumps(checked, indent=2) + "\n")
        staged_receipt.replace(receipt_path)
        new_proof.replace(proof_path)
        staged.replace(archive)
    except BaseException:
        if staged.exists():
            restore(journal)
        raise
    print(f"{checked['archive_sha256']}  {archive.name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "live_boot", "historical_readback", "proof", "owner_certificate"):
        parser.add_argument(name, type=Path, nargs="?")
    parser.add_argument("--apply", nargs=2, metavar=("STAGE", "OWNER_KEY"), type=Path)
    parser.add_argument("--restore", type=Path)
    args = parser.parse_args()
    if args.restore:
        restore(args.restore)
        return
    if not all((args.archive, args.live_boot, args.historical_readback, args.proof, args.owner_certificate)):
        parser.error("Provide the exact RC2, both normalized boot evidence files, signature proof and owner certificate")
    receipt_file = args.archive.with_suffix(args.archive.suffix + ".receipt.json")
    receipt = TOOLS["read_json"](receipt_file)
    evidence = image_evidence(args.live_boot, args.historical_readback)
    changes = plan(args.archive, receipt, TOOLS["read_json"](args.proof), args.owner_certificate)
    print("Validated exact historical C2 normalization and three fixed-length ZIP edits.", flush=True)
    if args.apply:
        apply(args.archive, args.owner_certificate, args.proof, receipt_file, receipt, evidence, changes, *args.apply)


if __name__ == "__main__":
    main()
