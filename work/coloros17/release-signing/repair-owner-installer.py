#!/usr/bin/env python3
"""Replace two stored installer entries in the existing ROM ZIP without copying payloads."""

import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
from zipfile import ZIP_STORED, ZipFile


TOOLS = Path(__file__).resolve().parent
PACKAGER = runpy.run_path(str(TOOLS / "build-signed-package.py"))
UPDATER = PACKAGER["UPDATE_PATH"] + "updater-script"
HELPER = PACKAGER["DEVICE_CHECK"]


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def pad_text(text, size):
    data = text.encode()
    extra = size - len(data)
    if extra < 2 or not data.endswith(b"\n"):
        raise ValueError(f"The repaired text cannot occupy its previous {size}-byte entry")
    return data + b"#" + b" " * (extra - 2) + b"\n"


def central_crc_offsets(archive, names):
    stream = archive.fp
    offsets = {}
    stream.seek(archive.start_dir)
    for info in archive.infolist():
        start = stream.tell()
        record = stream.read(46)
        if len(record) != 46 or record[:4] != b"PK\x01\x02":
            raise ValueError("Unexpected ZIP central record")
        name_length, extra_length, comment_length = struct.unpack_from("<HHH", record, 28)
        name = stream.read(name_length).decode("utf-8" if info.flag_bits & 0x800 else "cp437")
        if name != info.filename:
            raise ValueError("ZIP central entries are inconsistent")
        if name in names:
            value = record[16:20]
            if int.from_bytes(value, "little") != info.CRC:
                raise ValueError(f"Unexpected central CRC for {name}")
            offsets[name] = (start + 16, value)
        stream.seek(extra_length + comment_length, os.SEEK_CUR)
    return offsets


def local_entry(archive, info, payload):
    stream = archive.fp
    stream.seek(info.header_offset)
    record = stream.read(30)
    if len(record) != 30 or record[:4] != b"PK\x03\x04":
        raise ValueError("Unexpected ZIP local record")
    flags, codec = struct.unpack_from("<HH", record, 6)
    crc, compressed, uncompressed, name_size, extra_size = struct.unpack_from("<IIIHH", record, 14)
    if (flags & 9 or codec != ZIP_STORED or (crc, compressed, uncompressed) != (
            info.CRC, len(payload), len(payload)) or stream.read(name_size) != info.filename.encode()):
        raise ValueError("The installer is not a plain stored ZIP member with known bounds")
    start = stream.tell() + extra_size
    return (info.header_offset + 14, record[14:18]), start


def member_layout(infos):
    return {
        info.filename: (info.header_offset, info.file_size, info.compress_size, info.compress_type, info.flag_bits,
                        info.extra, info.comment, None if info.filename in (HELPER, UPDATER) else info.CRC)
        for info in infos
    }


def plan_repair(archive_path, source_plan, receipt):
    with ZipFile(archive_path) as archive:
        infos = archive.infolist()
        if len(infos) != len({info.filename for info in infos}):
            raise ValueError("The original ZIP has duplicate members")
        manifest = json.loads(archive.read("p3s-image-manifest.json"))
        if manifest != {"scope": receipt["scope"], "partitions": receipt["partitions"]} or (
            manifest["scope"] != "owner-unlocked-recovery-candidate"
        ):
            raise ValueError("The signed image manifest and original receipt do not agree")
        original_helper = archive.read(HELPER)
        original_script = archive.read(UPDATER)
        if (b'count="$((n / 4096))"' not in original_helper
                or b'"2890846208"' not in original_script or b'"2945126400"' not in original_script):
            raise ValueError("The original ROM ZIP does not have the known readback arithmetic defect")
        helper = PACKAGER["device_check"](source_plan)
        updater = PACKAGER["updater_script"](source_plan, manifest["partitions"], "orange")
        subprocess.run(["sh", "-n"], input=helper, text=True, check=True)
        if '"705773"' not in updater or '"719025"' not in updater:
            raise ValueError("The repaired transfer bounds do not match the exact large images")
        patches = []
        central = central_crc_offsets(archive, {HELPER, UPDATER})
        for name, before, repaired in ((HELPER, original_helper, helper), (UPDATER, original_script, updater)):
            info = archive.getinfo(name)
            if info.compress_type != ZIP_STORED:
                raise ValueError(f"Cannot replace the compressed {name} at its existing offset")
            replacement = pad_text(repaired, len(before))
            local, start = local_entry(archive, info, before)
            cd = central[name]
            crc = struct.pack("<I", binascii.crc32(replacement))
            patches.extend(((start, before, replacement), (*local, crc), (*cd, crc)))
        layout = member_layout(infos)
        signed_end = receipt["signer"]["signed_bytes"]
        comment = struct.pack("<H", len(archive.comment)) + archive.comment
        end = 0
        for offset, before, after in sorted(patches):
            if offset < end or len(before) != len(after) or offset + len(before) > signed_end:
                raise ValueError("The repair would cross a signed ZIP member or archive boundary")
            end = offset + len(before)
        if signed_end + len(comment) != archive_path.stat().st_size:
            raise ValueError("The original recovery signature does not match its archive length")
        archive.fp.seek(signed_end - 20)
        tail = archive.fp.read()
        if not tail.startswith(b"PK\x05\x06") or tail[20:] != comment:
            raise ValueError("The original ZIP EOCD and signed recovery comment do not agree")
    return patches, layout, signed_end, tail


def apply_repair(archive, receipt_file, receipt, patches, layout, signed_end, tail,
                 directory, key, certificate, previous, proof_file):
    old = read_json(previous)
    if old["archive"] != archive.name or old["archive_bytes"] != archive.stat().st_size:
        raise ValueError("The original independent archive verification describes a different input")
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != old["archive_sha256"]:
            raise ValueError("The current ZIP bytes differ from the original independently verified file")
    if directory.stat().st_dev != archive.stat().st_dev:
        raise ValueError("Archive repair and output must be on one volume")
    staged = directory / f"repairing-{archive.name}"
    staged_receipt = staged.with_suffix(staged.suffix + ".receipt.json")
    staged_proof = directory / "installer-arithmetic-repair-verification.json"
    journal = directory / "installer-arithmetic-original-bytes.json"
    if any(path.exists() for path in (staged, staged_receipt, staged_proof, journal)):
        raise FileExistsError("Previous installer arithmetic repair artifacts already exist")
    with journal.open("x") as log:
        json.dump({"archive": str(archive), "original_verified_sha256": old["archive_sha256"],
                   "staged": str(staged), "signed_end": signed_end, "original_patches": [
                       {"offset": offset, "original": base64.b64encode(data).decode()}
                       for offset, data, _ in patches
                   ], "original_eocd_with_signature": base64.b64encode(tail).decode()}, log, indent=2)
        log.flush()
        os.fsync(log.fileno())
    archive.rename(staged)
    try:
        with staged.open("r+b") as stream:
            for offset, before, after in patches:
                stream.seek(offset)
                if stream.read(len(before)) != before:
                    raise ValueError("An original ZIP plaintext or CRC differs from the validated repair")
                stream.seek(offset)
                stream.write(after)
            stream.seek(signed_end - 20)
            if stream.read() != tail:
                raise ValueError("The old ZIP EOCD or recovery comment differs from documented signed bytes")
            stream.seek(signed_end)
            stream.write(b"\0\0")
            stream.truncate()
        with ZipFile(staged) as check:
            if member_layout(check.infolist()) != layout:
                raise ValueError("Recorded member geometry, ZIP metadata or unchanged member CRCs changed")
            for name in (HELPER, UPDATER):
                check.read(name)
        receipt["signer"] = PACKAGER["SIGNING"]["sign_zip"](staged, key, certificate)
        receipt["installer_revision"] = 2
        receipt["unchanged_payloads_from_archive_sha256"] = old["archive_sha256"]
        staged_receipt.write_text(json.dumps(receipt, indent=2) + "\n")
        verifier = runpy.run_path(str(TOOLS / "verify-owner-package.py"))
        result = verifier["verify"](staged, certificate)
        result["archive"] = archive.name
        result["installer_revision"] = 2
        staged_proof.write_text(json.dumps(result, indent=2) + "\n")
        staged.replace(archive)
    except BaseException:
        with staged.open("r+b") as stream:
            for offset, before, _ in patches:
                stream.seek(offset)
                stream.write(before)
            stream.seek(signed_end - 20)
            stream.write(tail)
            stream.truncate()
        staged.replace(archive)
        raise
    staged_receipt.replace(receipt_file)
    staged_proof.replace(proof_file)
    print(result["archive_sha256"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("source_plan", type=Path)
    parser.add_argument("--apply", nargs=5, metavar=("STAGE", "KEY", "CERT", "OLD_PROOF", "NEW_PROOF"), type=Path)
    args = parser.parse_args()
    receipt_file = args.archive.with_suffix(args.archive.suffix + ".receipt.json")
    receipt = read_json(receipt_file)
    changes = plan_repair(args.archive, read_json(args.source_plan), receipt)
    print(f"Validated {len(changes[0])} disjoint byte ranges and unchanged geometry for {len(changes[1])} ZIP entries.",
          flush=True)
    if args.apply:
        apply_repair(args.archive, receipt_file, receipt, *changes, *args.apply)


if __name__ == "__main__":
    main()
