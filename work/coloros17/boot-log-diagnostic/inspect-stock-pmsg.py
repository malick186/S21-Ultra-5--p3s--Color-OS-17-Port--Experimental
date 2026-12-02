#!/usr/bin/env python3
"""Verify the SM-G998B C2 pmsg control against local firmware inputs only."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile


PROJECT = Path(__file__).resolve().parents[1]
STOCK_HASHES = {
    "boot": "28818995d6c3060df19602a0104c2c7dac9861f31f2620f9dab8466e6cdf51a1",
    "vendor_boot": "f5b18d6b18230702cef98d80f4543a0f452cddb5829310b3acdafd6d600a60b5",
    "recovery": "9c31ee58fa14d576b90897ebf54a4a8f5afa115651842ec867a9a9c28136f220",
    "dtbo": "f7c96bf0fb7dc67c82c05c7ed02cc74aa40e5f1f8ae68f2b6b47cc38e556dd34",
}
OWNER_RECOVERY = "004ebbb37f200e9d6072281e50ca465aa8b55f5050c8014f3fc382b45949d5dd"
STOCK_POLICY = "fa4a89aa2ed44dbbdfc9275e71a1f7c6ae96e1069412680cbc0fc493dfba6bc0"
STOCK_UEVENTD = "114a7e64878fe7d215a665f2128c215d6802327f0131f0f9f29a3a74063a778c"
RC7_RECOVERY_LOG = PROJECT.parents[1] / "outputs/SM-G998B-ColorOS-17-RC7-failure-logs/recovery.log"
RC7_RECOVERY_LOG_SHA = "f2674d750f5a4cc175956b55900db1787d00d8e4db70dc77a708f7741bfed2ac"
EXPECTED = {
    "base": 0x8F000000,
    "reserved_bytes": 0x40000,
    "record_bytes": 0x20000,
    "console_bytes": 0,
    "ftrace_bytes": 0,
    "pmsg_bytes": 0x20000,
}


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def uint(blob, offset):
    return struct.unpack_from("<I", blob, offset)[0]


def recovery_parts(raw, align):
    if raw[:8] != b"ANDROID!" or uint(raw, 40) != 2 or uint(raw, 36) != 4096:
        raise ValueError("Unexpected recovery image header")
    page = uint(raw, 36)
    ramdisk_start = page + align(uint(raw, 8), page)
    dtb_start = align(uint(raw, 1644), page) + sum(align(uint(raw, p), page) for p in (8, 16, 24, 1632))
    return raw[ramdisk_start:ramdisk_start + uint(raw, 16)], raw[dtb_start:dtb_start + uint(raw, 1648)]


def recovery_selinux_argument(raw):
    cmdline = b" ".join(raw[start:end].split(b"\0", 1)[0] for start, end in ((64, 576), (608, 1632)))
    [value] = [token.decode("ascii") for token in cmdline.split() if token.startswith(b"androidboot.selinux=")]
    return value


def for_ramoops(dtb, tree):
    _, blobs = tree["table"](dtb)
    layouts = []
    for blob in blobs:
        values = {key: value for (node, key), value in tree["properties"](blob).items()
                  if node == "/reserved-memory/ramoops@8f000000"}
        if values.get("compatible") != b"ramoops\0" or len(values.get("reg", b"")) != 12:
            raise ValueError("Unexpected DTB ramoops node or address/size cells")
        base, size = struct.unpack(">QI", values["reg"])
        layouts.append({"base": base, "reserved_bytes": size, **{
            name.replace("-size", "_bytes"): int.from_bytes(values.get(name, b"\0"), "big")
            for name in ("record-size", "console-size", "ftrace-size", "pmsg-size")}})
    return layouts


def shell_permissions(policy_tool_dir):
    policy = policy_tool_dir / "inputs/stock-precompiled.policy"
    if digest(policy.read_bytes()) != STOCK_POLICY:
        raise ValueError("Unexpected retained C2 SELinux policy")
    checks = [(device, permission) for device in ("pmsg_device", "kmsg_device")
              for permission in ("open", "write")]
    query = "".join(f"permit\tshell-{device}-{perm}\tu:r:shell:s0\tu:object_r:{device}:s0\tchr_file\t{perm}\n"
                    for device, perm in checks)
    rows = subprocess.run([policy_tool_dir / "query-policy", policy], input=query, text=True,
                          capture_output=True, check=True).stdout.splitlines()
    actual = {row.split("\t")[0]: row.split("\t")[1] for row in rows}
    expected = {f"shell-{device}-{perm}": "allowed" if device == "pmsg_device" else "denied"
                for device, perm in checks}
    if actual != expected:
        raise ValueError("C2 shell policy no longer has the measured device permissions")
    return actual


def inspect(ap, owner_recovery):
    parse_boot = runpy.run_path(str(PROJECT / "overlay-build/inspect-p3s-boot-reference.py"))
    parse_fdt = runpy.run_path(str(PROJECT / "first-boot-audit/Check-KernelAndFdt.py"))
    tree = runpy.run_path(str(PROJECT / "release-signing/compare-dtbo.py"))
    with tarfile.open(ap, mode="r:") as tar:
        images = {}
        for name, expected in STOCK_HASHES.items():
            source = tar.extractfile(f"{name}.img.lz4")
            if source is None:
                raise ValueError(f"Missing C2 AP member {name}")
            with source:
                data = subprocess.run(["lz4", "-dc"], input=source.read(), capture_output=True, check=True).stdout
            if digest(data) != expected:
                raise ValueError(f"Unexpected decompressed C2 AP digest for {name}")
            images[name] = data

    owner = owner_recovery.read_bytes()
    if digest(owner) != OWNER_RECOVERY:
        raise ValueError("Unexpected signed owner OrangeFox image")
    stock_ramdisk, stock_recovery_dtb = recovery_parts(images["recovery"], parse_boot["aligned"])
    _, owner_recovery_dtb = recovery_parts(owner, parse_boot["aligned"])
    layouts = {
        "stock_normal": for_ramoops(parse_fdt["vendor_dtb"](images["vendor_boot"], parse_boot), tree),
        "stock_recovery": for_ramoops(stock_recovery_dtb, tree),
        "owner_orangefox": for_ramoops(owner_recovery_dtb, tree),
    }
    if any(layout != [EXPECTED] for layout in layouts.values()):
        raise ValueError("Expected matching measured pmsg geometry for all C2 control DTBs")
    _, overlays = tree["table"](images["dtbo"])
    for overlay in overlays:
        if any("ramoops" in node or "ramoops" in key or b"ramoops" in value
               for (node, key), value in tree["properties"](overlay).items()):
            raise ValueError("A stock overlay references ramoops")

    ramdisks = {name: parse_boot["section"](images[name]) for name in ("boot", "vendor_boot")}
    rules = {}
    for name, ramdisk in {**ramdisks, "recovery": stock_ramdisk}.items():
        _, decoded = parse_boot["uncompressed"](ramdisk)
        rules[name] = {path: data for path, _, data in parse_boot["entries"](decoded) if path.endswith("ueventd.rc")}
    recovery_ueventd = rules["recovery"]["system/etc/ueventd.rc"]
    lines = [line.decode().split() for line in recovery_ueventd.splitlines() if line.startswith(b"/dev/pmsg0 ")]
    if (rules["boot"] or rules["vendor_boot"] or digest(recovery_ueventd) != STOCK_UEVENTD
            or lines != [["/dev/pmsg0", "0222", "root", "log"]]):
        raise ValueError("Unexpected control ramdisk pmsg DAC evidence")

    kernel = images["boot"][4096:4096 + uint(images["boot"], 8)]
    _, start, embedded = kernel.partition(b"IKCFG_ST")
    packed, end, _ = embedded.partition(b"IKCFG_ED")
    if not start or not end:
        raise ValueError("The exact stock kernel has no embedded config")
    cfg = gzip.decompress(packed)
    needed_options = ("CONFIG_PSTORE=y", "CONFIG_PSTORE_RAM=y", "CONFIG_PSTORE_PMSG=y", "CONFIG_SECURITY_SELINUX=y")
    if any(value.encode() not in cfg.splitlines() for value in needed_options):
        raise ValueError("The C2 stock kernel lacks one of the required features")

    # The Samsung boot path can override the image header. A prior property is
    # useful provenance, but a fresh getenforce plus kernel flag is the live gate.
    prior_log = RC7_RECOVERY_LOG.read_bytes()
    if digest(prior_log) != RC7_RECOVERY_LOG_SHA or b"ro.boot.selinux=enforcing" not in prior_log.splitlines():
        raise ValueError("The archived owner OrangeFox property observation does not match the recorded trial")
    return {
        "scope": "Offline verification of an unmodified C2 Android pmsg marker and same-layout recovery readers",
        "model": "SM-G998B",
        "stock_build": "G998BXXSJHZC2",
        "ap_basename": ap.name,
        "stock_image_sha256": STOCK_HASHES,
        "owner_recovery_sha256": OWNER_RECOVERY,
        "ramoops": layouts,
        "stock_dtbo_overlay_count": len(overlays),
        "stock_dtbo_ramoops_references": 0,
        "stock_boot_kernel_sha256": digest(kernel),
        "stock_boot_kernel_config_sha256": digest(cfg),
        "verified_stock_kernel_options": needed_options,
        "stock_selinux_policy_sha256": STOCK_POLICY,
        "stock_shell_device_access_vectors": shell_permissions(PROJECT / "policy-release/runtime-audit"),
        "stock_recovery_ueventd_sha256": STOCK_UEVENTD,
        "stock_recovery_pmsg_dac_rule": " ".join(lines[0]),
        "generic_and_vendor_ramdisk_ueventd_present": False,
        "raw_recovery_header_selinux_argument": {
            "stock_recovery": recovery_selinux_argument(images["recovery"]),
            "owner_orangefox": recovery_selinux_argument(owner),
        },
        "prior_owner_orangefox_boot_property": "ro.boot.selinux=enforcing",
        "prior_owner_orangefox_log_sha256": RC7_RECOVERY_LOG_SHA,
        "recovery_live_enforcement_required": True,
        "normal_stock_live_enforcement_and_node_required": True,
        "normal_stock_live_marker_write_verified": False,
        "download_mode_retention_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    ap, = (PROJECT / "firmware/stock/verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    owner = PROJECT / "release-signing/owner-recovery-bootstrap/recovery.img"
    result = json.dumps(inspect(ap, owner), indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(result)
    else:
        print(result, end="")


if __name__ == "__main__":
    main()
