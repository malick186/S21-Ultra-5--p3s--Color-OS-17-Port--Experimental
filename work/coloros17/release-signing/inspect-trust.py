#!/usr/bin/env python3
"""Collect exact SM-G998B recovery and hardware trust evidence without signing."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tarfile
import tempfile
from zipfile import ZipFile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tool(*arguments, input_data=None):
    proc = subprocess.run([str(value) for value in arguments], input=input_data,
                          capture_output=True, check=False)
    if proc.returncode:
        raise ValueError(f"{arguments[0]} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def header_types(module, header):
    names = [name for name, info in module["ALGORITHMS"].items()
             if info.algorithm_type == header.algorithm_type]
    return {"algorithm": names[0], "flags": header.flags,
            "rollback_index": header.rollback_index,
            "rollback_index_location": header.rollback_index_location,
            "required_libavb_version": f"{header.required_libavb_version_major}.{header.required_libavb_version_minor}"}


def summarize_vbmeta(module, path):
    avb = module["Avb"]()
    image = module["ImageHandler"](str(path), read_only=True)
    footer, header, descriptors, _ = avb._parse_image(image)
    offset = footer.vbmeta_offset if footer else 0
    image.seek(offset)
    blob = image.read(header.SIZE + header.authentication_data_block_size + header.auxiliary_data_block_size)
    key_base = header.SIZE + header.authentication_data_block_size + header.public_key_offset
    key = blob[key_base:key_base + header.public_key_size]
    result = header_types(module, header)
    result["partition_image_sha256"] = sha(path.read_bytes())
    result["embedded_public_key_sha256"] = sha(key) if key else None
    result["signature_verified_using_embedded_key"] = (
        module["verify_vbmeta_signature"](header, blob) if key else False
    )
    result["descriptors"] = []
    for item in descriptors:
        if not hasattr(item, "partition_name"):
            continue
        row = {"partition": item.partition_name,
               "kind": type(item).__name__,
               "descriptor_sha256": sha(item.encode()),
               "flags": item.flags}
        if isinstance(item, module["AvbChainPartitionDescriptor"]):
            row["rollback_index_location"] = item.rollback_index_location
            row["child_public_key_sha256"] = sha(item.public_key)
        result["descriptors"].append(row)
    return result


def pkcs7_footer(archive):
    """Read the recovery OTA PKCS#7 envelope using the AOSP six-byte footer format."""
    with archive.open("rb") as source:
        source.seek(-6, 2)
        footer = source.read(6)
        signature_start, marker, comment_size = struct.unpack("<HHH", footer)
        if marker != 0xffff or signature_start <= 6 or signature_start > comment_size:
            raise ValueError("The exact previous recovery ZIP has no recognized signature footer")
        source.seek(-signature_start, 2)
        return source.read(signature_start - 6)


def recovery_trust(archive, tests):
    with ZipFile(archive) as package:
        certificate = package.read("META-INF/com/android/otacert")
        device_assertion = package.read("META-INF/com/android/metadata").decode()
    cert_info = tool("openssl", "x509", "-noout", "-subject", "-issuer", "-fingerprint", "-sha256",
                     input_data=certificate).decode().splitlines()
    package_cert = tool("openssl", "x509", "-outform", "DER", input_data=certificate)
    footer_certs = tool("openssl", "pkcs7", "-inform", "DER", "-print_certs",
                        input_data=pkcs7_footer(archive))
    footer_cert = tool("openssl", "x509", "-outform", "DER", input_data=footer_certs)
    if package_cert != footer_cert:
        raise ValueError("The prior package's declared certificate differs from its signature certificate")
    logs = {}
    for recovery in ("TWRP", "OrangeFox"):
        folder = tests / recovery
        console = (folder / "install-console.txt").read_bytes()
        text = console.lower()
        logs[recovery] = {
            "signature_accepted": b"zip signature verified successfully" in text,
            "installer_succeeded": b"script succeeded" in text,
            "console_sha256": sha(console),
        }
    return {"prior_recovery_zip_certificate_sha256_der": sha(package_cert),
            "certificate_details": cert_info,
            "certificate_matches_whole_zip_signature_envelope": True,
            "prior_recoveries": logs,
            "prior_device_assertions": [line for line in device_assertion.splitlines()
                                        if line.startswith(("pre-device=", "ota-type="))],
            "trust_scope": "Prior recovery ZIP acceptance only"}


def pit_evidence(pit, geometry):
    text = pit.read_text(encoding="utf-8-sig")
    entries = {}
    for body in re.split(r"(?m)^--- Entry #\d+ ---\s*$", text)[1:]:
        name = re.search(r"(?m)^Partition Name: (\w+)\s*$", body)
        blocks = re.search(r"(?m)^Partition Block Count: (\d+)\s*$", body)
        if not name or not blocks:
            raise ValueError("Unrecognized live PIT record")
        entries[name[1].lower()] = int(blocks[1])
    super_bytes = int(geometry["readback"]["block_devices"][0]["size"])
    block_bytes, remainder = divmod(super_bytes, entries["super"])
    if remainder or block_bytes != 4096:
        raise ValueError("The live PIT does not match the measured C2 super geometry")
    return {"entries": len(entries), "block_bytes_mapped_from_measured_super": block_bytes,
            "selected_partition_bytes": {name: entries[name] * block_bytes for name in
                                         ("boot", "vendor_boot", "dtbo", "recovery", "vbmeta", "vbmeta_system", "super")},
            "named_avb_custom_key_partition": "avb_custom_key" in entries,
            "named_root_of_trust_partition_establishes_key_enrollment": False}


def inspect(project, avbtool, prior_zip, prior_tests):
    module = runpy.run_path(str(avbtool))
    stock_folder = project / "firmware" / "stock"
    ap, = (stock_folder / "verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    geometry = json.loads((project / "validation" / "super-geometry.json").read_text())
    baseline = json.loads((project / "baseline-current-android17" / "device.json").read_text())
    props = next(value for value in baseline.values()
                 if isinstance(value, dict) and "ro.boot.verifiedbootstate" in value)
    result = pit_evidence(stock_folder / "live-pit.txt", geometry)
    result["prior_device"] = {name: props[name] for name in
                              ("ro.boot.verifiedbootstate", "ro.boot.flash.locked", "ro.boot.vbmeta.device_state")}
    result["prior_recovery"] = recovery_trust(prior_zip, prior_tests)
    with tempfile.TemporaryDirectory(prefix="p3s-trust-probe-") as temp:
        temp = Path(temp)
        with tarfile.open(ap, mode="r:") as samsung, ZipFile(prior_zip) as prior:
            for label, source in (("stock_c2", samsung), ("prior_rc1", prior)):
                result[label] = {}
                for partition in ("vbmeta", "vbmeta_system"):
                    if label == "stock_c2":
                        with source.extractfile(f"{partition}.img.lz4") as member:
                            raw = tool("lz4", "-dc", input_data=member.read())
                    else:
                        raw = source.read(f"{partition}.img")
                    local = temp / f"{label}-{partition}.img"
                    local.write_bytes(raw)
                    result[label][partition] = summarize_vbmeta(module, local)
    result["target_owner_avb_key_hardware_acceptance_established"] = False
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("project", type=Path)
    p.add_argument("avbtool", type=Path)
    p.add_argument("prior_zip", type=Path)
    p.add_argument("prior_tests", type=Path)
    p.add_argument("output_json", type=Path)
    args = p.parse_args()
    result = inspect(args.project, args.avbtool, args.prior_zip, args.prior_tests)
    args.output_json.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
