#!/usr/bin/env python3
"""Check a root-free p3s Image against the exact retained early modules."""

import argparse
from gzip import decompress
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
from struct import unpack_from


PROJECT = Path(__file__).resolve().parent.parent
REFERENCE_VENDOR_BOOT = "556f453c44e8b9982a1765e22221efdcdb75af5a8a0725750d315d0e74a9ac37"
REQUIRED = {
    "CONFIG_ANDROID_KABI_RESERVE=y",
    "CONFIG_ARM64_4K_PAGES=y",
    "CONFIG_CFI_CLANG=y",
    "CONFIG_CFI_CLANG_SHADOW=y",
    "CONFIG_EROFS_FS=y",
    "CONFIG_EROFS_FS_ZIP=y",
    "CONFIG_LZ4_DECOMPRESS=y",
    "CONFIG_MODVERSIONS=y",
    "CONFIG_OVERLAY_FS=y",
    "CONFIG_SECURITY_SELINUX=y",
    "CONFIG_SECURITY_SELINUX_ALWAYS_ENFORCE=y",
}


def digest(data):
    return sha256(data).hexdigest()


def check(artifacts, baseline_symvers, vendor_boot):
    elf = runpy.run_path(str(PROJECT / "first-boot-audit/Check-EarlyModules.py"))
    ramdisk = runpy.run_path(str(PROJECT / "overlay-build/inspect-p3s-boot-reference.py"))
    image = (artifacts / "Image").read_bytes()
    vendor = vendor_boot.read_bytes()
    if digest(vendor) != REFERENCE_VENDOR_BOOT:
        raise ValueError("Vendor boot differs from the hardware-booted p3s control")
    config = decompress(image[image.index(b"IKCFG_ST") + 8:image.index(b"IKCFG_ED")])
    configured = set(config.decode().splitlines())
    missing = REQUIRED - configured
    root_options = sorted(line for line in configured if line.startswith("CONFIG_KSU"))
    if missing or root_options:
        raise ValueError(f"Unexpected kernel settings: missing={sorted(missing)}, root={root_options}")
    caps = (b"netlink_xperm", b"functionfs_seclabel")
    if any(cap + b"\0" not in image for cap in caps):
        raise ValueError("The kernel image lacks an expected SELinux policy capability name")
    symbols = {
        line.split()[2]: int(line.split()[0], 16)
        for line in (artifacts / "System.map").read_text().splitlines()
    }
    root_symbols = sorted(name for name in symbols if re.search(r"(?:^|[_.])(?:ksu_|susfs_|kernelsu_)", name))
    if root_symbols:
        raise ValueError(f"Found retained KernelSU or SUSFS code symbols: {root_symbols[:12]}")

    baseline = elf["exports"](baseline_symvers)
    new = elf["exports"](artifacts / "Module.symvers")
    candidate = {name: row for name, row in new.items() if row[1] == "vmlinux"}
    result, _ = elf["inspect"](vendor, ramdisk, baseline, candidate)
    if result["module_file_count"] != 284 or result["mismatched_imports"]:
        rejected = list(result["mismatched_imports"].items())
        raise ValueError(f"Retained module CRC mismatch: {rejected[:12]}")
    result.pop("modules")
    result["kernel"] = {
        "image_sha256": digest(image),
        "config_sha256": digest(config),
        "supported_policycaps": [cap.decode() for cap in caps],
        "arm64_text_offset": unpack_from("<Q", image, 8)[0],
        "arm64_memory_bytes": unpack_from("<Q", image, 16)[0],
        "cfi_check_image_offset": symbols["__cfi_check"] - symbols["_text"],
        "cfi_slowpath_crc": hex(candidate["__cfi_slowpath"][0]),
        "module_layout_crc": hex(candidate["module_layout"][0]),
    }
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("baseline_symvers", type=Path)
    parser.add_argument("--vendor-boot", type=Path,
                        default=PROJECT / "release-signing/rc2-boot-delivery/vendor_boot.img")
    args = parser.parse_args()
    print(json.dumps(check(args.artifacts, args.baseline_symvers, args.vendor_boot), indent=2))
