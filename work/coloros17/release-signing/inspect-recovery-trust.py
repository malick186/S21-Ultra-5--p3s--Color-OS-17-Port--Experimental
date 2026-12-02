#!/usr/bin/env python3
"""Inspect only public trust keys from retained p3s recovery images."""

import argparse
import hashlib
from io import BytesIO
import json
import lzma
from pathlib import Path
import re
import runpy
import struct
import tarfile
from zipfile import ZipFile


PUBLIC_PATHS = ("res/keys", "twres/keys", "etc/otacerts.zip", "system/etc/security/otacerts.zip",
                "system/etc/otacerts.zip", "etc/security/otacerts.zip")


def section(image, helper):
    if image[:8] != b"ANDROID!":
        raise ValueError("Recovery does not have a recognized Android boot format")
    version = struct.unpack_from("<I", image, 40)[0]
    if version in (3, 4):
        kernel, ramdisk = struct.unpack_from("<II", image, 8)
        page_size = 4096
    elif version in (0, 1, 2):
        kernel = struct.unpack_from("<I", image, 8)[0]
        ramdisk = struct.unpack_from("<I", image, 16)[0]
        page_size = struct.unpack_from("<I", image, 36)[0]
    else:
        raise ValueError("Unsupported recovery boot version")
    if page_size not in (2048, 4096, 8192, 16384):
        raise ValueError("Unexpected recovery page size")
    first = page_size + helper["aligned"](kernel, page_size)
    packed = image[first:first + ramdisk]
    if len(packed) != ramdisk or not packed:
        raise ValueError("Truncated recovery ramdisk")
    if packed.startswith(b"\xfd7zXZ\x00"):
        codec, unpacked = "xz", lzma.decompress(packed)
    else:
        codec, unpacked = helper["uncompressed"](packed)
    return version, codec, unpacked


def signer_identity(certificate, tool):
    certificate_der = tool("openssl", "x509", "-outform", "DER", input_data=certificate)
    modulus = tool("openssl", "x509", "-noout", "-modulus", input_data=certificate).decode().strip()
    numeric = modulus.removeprefix("Modulus=")
    n = int(numeric, 16) if re.fullmatch(r"[0-9A-Fa-f]+", numeric) else None
    details = tool("openssl", "x509", "-noout", "-subject", "-issuer", "-dates", input_data=certificate)
    return {"der_certificate_sha256": hashlib.sha256(certificate_der).hexdigest(),
            "public_identity": details.decode(errors="replace").splitlines(),
            "modulus_sha256": (hashlib.sha256(n.to_bytes((n.bit_length() + 7) // 8, "big")).hexdigest()
                               if n is not None else None)}


def mincrypt_keys(text):
    rows = re.finditer(r"(?:\bv(\d+)\s*)?\{\s*(\d+)\s*,\s*(?:0x[0-9A-Fa-f]+|\d+)\s*,"
                       r"\s*\{([^{}]+)\}\s*,\s*\{[^{}]+\}\s*\}", text)
    result = []
    for entry in rows:
        version = int(entry[1] or "1")
        word_count = int(entry[2])
        words = [int(word.strip(), 0) for word in entry[3].split(",") if word.strip()]
        if len(words) != word_count or word_count not in (64, 128):
            raise ValueError("Unexpected legacy RSA key layout")
        n = sum(word << (32 * index) for index, word in enumerate(words))
        result.append({"key_format_version": version, "bits": 32 * word_count,
                       "modulus_sha256": hashlib.sha256(n.to_bytes(word_count * 4, "big")).hexdigest()})
    return result


def inspect(path, ramdisk, tool):
    return inspect_bytes(path.name, path.read_bytes(), ramdisk, tool)


def inspect_bytes(image_name, image, ramdisk, tool):
    version, compression, cpio = section(image, ramdisk)
    store = []
    for name, mode, value in ramdisk["entries"](cpio):
        if name not in PUBLIC_PATHS and not name.endswith(".x509.pem"):
            continue
        if mode & 0o170000 != 0o100000:
            continue
        keys = []
        if name.endswith(".zip"):
            with ZipFile(BytesIO(value)) as bundle:
                for member in bundle.namelist():
                    if not member.endswith("/"):
                        keys.append({"ring_member": member, **signer_identity(bundle.read(member), tool)})
        elif name.endswith(".pem"):
            keys.append(signer_identity(value, tool))
        else:
            keys = mincrypt_keys(value.decode("ascii"))
        store.append({"ramdisk_path": name, "keyring_sha256": hashlib.sha256(value).hexdigest(), "keys": keys})
    return {"file_name": image_name, "sha256": hashlib.sha256(image).hexdigest(),
            "boot_header_version": version, "ramdisk_compression": compression, "public_trust_files": store}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("certificate_directory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("recovery_images", type=Path, nargs="+")
    parser.add_argument("--public-certificate-directory", type=Path, action="append", default=[])
    parser.add_argument("--stock-ap", type=Path)
    args = parser.parse_args()
    module = runpy.run_path(str(args.project / "overlay-build" / "inspect-p3s-boot-reference.py"))
    tool = runpy.run_path(str(args.project / "release-signing" / "inspect-trust.py"))["tool"]
    published = []
    for directory in (args.certificate_directory, *args.public_certificate_directory):
        for certificate in sorted(directory.glob("*.x509.pem")):
            published.append({"public_certificate_file": certificate.name,
                              **signer_identity(certificate.read_bytes(), tool)})
    images = [inspect(path, module, tool) for path in args.recovery_images]
    c2 = None
    if args.stock_ap is not None:
        with tarfile.open(args.stock_ap, mode="r:") as stock:
            with stock.extractfile("recovery.img.lz4") as entry:
                payload = tool("lz4", "-dc", input_data=entry.read())
        c2 = inspect_bytes("exact-C2-stock-recovery.img", payload, module, tool)
    for image in [*images, c2] if c2 else images:
        for store in image["public_trust_files"]:
            for key in store["keys"]:
                key["matching_known_public_certificates"] = [
                    cert["public_certificate_file"] for cert in published
                    if (key["modulus_sha256"] is not None and cert["modulus_sha256"] == key["modulus_sha256"])
                    or (cert["der_certificate_sha256"] == key.get("der_certificate_sha256"))]
    args.output.write_text(json.dumps({"saved_recovery_images": images, "stock_C2_AP_recovery": c2,
                                       "known_public_certificates": published,
                                       "scope": "Local exact image trust-store inspection. No live recovery challenge."},
                                      indent=2) + "\n")


if __name__ == "__main__":
    main()
