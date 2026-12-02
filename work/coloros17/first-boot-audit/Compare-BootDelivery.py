#!/usr/bin/env python3
"""Compare the flashed boot payloads, C2 stock and the previously booted p3s RC1."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
from struct import unpack_from
import tarfile
from zipfile import ZipFile


def digest(value):
    return sha256(value).hexdigest()


def avb_record(data):
    result = {}
    offset = 0
    if data[-64:-60] == b"AVBf":
        original, offset, size = unpack_from(">3Q", data, len(data) - 52)
        result["footer"] = {"original_image_bytes": original, "offset": offset, "vbmeta_bytes": size}
    if data[offset:offset + 4] == b"AVB0":
        vbmeta = data[offset:]
        major, minor, auth, _, algorithm, _, _, _, _, public, public_size = unpack_from(">IIQQI6Q", vbmeta, 4)
        desc_offset, desc_bytes, index, flags, location = unpack_from(">3Q2I", vbmeta, 96)
        aux = 256 + auth
        result["header"] = {
            "required_libavb": f"{major}.{minor}", "algorithm_number": algorithm, "flags": flags,
            "rollback_index": index, "rollback_location": location,
            "public_key_sha256": digest(vbmeta[aux + public:aux + public + public_size]) if public_size else None,
        }
        records = []
        pos = aux + desc_offset
        end = pos + desc_bytes
        while pos < end:
            tag, following = unpack_from(">2Q", vbmeta, pos)
            record = vbmeta[pos:pos + 16 + following]
            row = {"tag": tag, "sha256": digest(record)}
            if tag == 0:
                key_len, value_len = unpack_from(">2Q", record, 16)
                row["property"] = record[32:32 + key_len].decode()
                start = 33 + key_len
                row["value"] = record[start:start + value_len].decode()
            elif tag == 1:
                row["name"] = record[180:180 + unpack_from(">I", record, 104)[0]].decode()
            elif tag == 2:
                row["name"] = record[132:132 + unpack_from(">I", record, 56)[0]].decode()
                row["image_bytes"] = unpack_from(">Q", record, 16)[0]
            elif tag == 4:
                slot, name_len = unpack_from(">2I", record, 16)
                row["name"] = record[92:92 + name_len].decode()
                row["chain_location"] = slot
            records.append(row)
            pos += len(record)
        result["descriptors"] = records
    return result


def image_record(data, name, reference):
    row = {"physical_bytes": len(data), "sha256": digest(data), "avb": avb_record(data)}
    if name not in ("boot", "vendor_boot"):
        return row
    ramdisk = reference["section"](data)
    align = reference["aligned"]
    row["ramdisk_bytes"] = len(ramdisk)
    row["ramdisk_sha256"] = digest(ramdisk)
    if name == "boot":
        kernel_len, _, version, header_len = unpack_from("<4I", data, 8)
        header_page = 4096
        kernel = data[header_page:header_page + kernel_len]
        text_offset, kernel_size, kernel_flags = unpack_from("<3Q", kernel, 8)
        payload_end = header_page + align(kernel_len, header_page) + len(ramdisk)
        row.update(header_version=unpack_from("<I", data, 40)[0], header_bytes=header_len,
                   os_version_encoding=version, kernel_bytes=kernel_len, kernel_sha256=digest(kernel),
                   arm64_image_magic=kernel[56:60].hex(), arm64_text_offset=text_offset,
                   arm64_image_size=kernel_size, arm64_flags=kernel_flags)
    else:
        header_version, header_page, kernel_addr, ramdisk_addr = unpack_from("<4I", data, 8)
        header_len, dtb_len, dtb_addr = unpack_from("<IIQ", data, 2096)
        dtb_start = align(header_len, header_page) + align(len(ramdisk), header_page)
        payload_end = dtb_start + dtb_len
        row.update(header_version=header_version, header_bytes=header_len, vendor_page_bytes=header_page,
                   kernel_addr=kernel_addr, ramdisk_addr=ramdisk_addr, dtb_bytes=dtb_len, dtb_addr=dtb_addr,
                   dtb_sha256=digest(data[dtb_start:payload_end]))
    row["page_header_sha256"] = digest(data[:header_page])
    tail_end = row["avb"].get("footer", {}).get("original_image_bytes", len(data))
    tail = data[payload_end:tail_end]
    row["payload_end"] = payload_end
    row["original_tail_bytes"] = len(tail)
    row["original_tail_nonzero_bytes"] = len(tail) - tail.count(0)
    row["samsung_enforce_marker_offset"] = data.find(b"SEANDROIDENFORCE", payload_end, tail_end)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("project", "prior_archive", "report"):
        parser.add_argument(argument, type=Path)
    args = parser.parse_args()
    project = args.project
    owner = project / "release-signing/owner-rom-avb"
    bootstrap = project / "release-signing/owner-recovery-bootstrap"
    reference = runpy.run_path(project / "overlay-build/inspect-p3s-boot-reference.py")
    tools = runpy.run_path(project / "release-signing/inspect-trust.py")
    stock_directory = project / "firmware/stock/verified"
    stock_ap, = stock_directory.glob("AP_G998BXXSJHZC2*.tar.md5")
    stock_bl, = stock_directory.glob("BL_G998BXXSJHZC2*.tar.md5")
    result = {"scope": "Offline source ARM64 delivery comparison. Samsung bootloader behavior is measured on device."}
    with tarfile.open(stock_ap, mode="r:") as samsung, ZipFile(args.prior_archive) as prior:
        for name in ("boot", "vendor_boot", "dtbo", "vbmeta", "vbmeta_system"):
            with samsung.extractfile(f"{name}.img.lz4") as member:
                stock = tools["tool"]("lz4", "-dc", input_data=member.read())
            result[name] = {"stock": image_record(stock, name, reference),
                            "prior": image_record(prior.read(f"{name}.img"), name, reference),
                            "flashed_owner": image_record((owner / f"{name}.img").read_bytes(), name, reference)}
    with tarfile.open(stock_bl, mode="r:") as bootloader, bootloader.extractfile("vbmeta.img.lz4") as member:
        data = tools["tool"]("lz4", "-dc", input_data=member.read())
        result["vbmeta"]["stock_bootloader_archive"] = image_record(data, "vbmeta", reference)
    result["vbmeta"]["accepted_recovery_bootstrap"] = image_record((bootstrap / "vbmeta.img").read_bytes(), "vbmeta", reference)
    args.report.write_text(json.dumps(result, indent=2) + "\n")
    print(args.report)


if __name__ == "__main__":
    main()
