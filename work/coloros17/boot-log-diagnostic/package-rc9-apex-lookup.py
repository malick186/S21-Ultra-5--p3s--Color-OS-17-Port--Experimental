#!/usr/bin/env python3
"""Package the matching RC9 APEX lookup policy inputs and their rollback."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZIP_STORED, ZipFile


HERE = Path(__file__).resolve().parent
SIGNING = HERE.parent / "release-signing"
HELPER = "p3s-rc9-apex-check.sh"


def guard(parts, direction, common, audio_usb=False):
    data = {}
    for part, _, _, hashes in parts:
        before, after = hashes[direction], hashes[1 - direction]
        data[part] = (before, after)
    second = "system" if audio_usb else "odm"
    vendor, other = (data[name] for name in ("vendor", second))
    companion_hash = common["SF_SIGNULL_ODM"] if audio_usb else common["DALVIK_SYSTEM"]
    other_size = 807_600_128 if audio_usb else 4_239_360
    extra_mounts = "|system|system_ext|tmp/system|system_root" if audio_usb else ""
    return f'''#!/sbin/sh
set -eu
partition_sha() {{
    test -b "$1" || return 1
    value=$(sha256sum "$1") || return 1
    printf '%s\\n' "${{value%% *}}"
}}
case "$1" in
check)
    if grep -qE ' /(vendor|tmp/vendor|odm|tmp/odm|system_root/(vendor|odm){extra_mounts})(/| )' /proc/self/mountinfo; then exit 1; fi
    test "$(partition_sha /dev/block/by-name/recovery)" = {common["RECOVERY"]}
    test "$(partition_sha /dev/block/by-name/vendor_boot)" = {common["VENDOR_BOOT"]}
    test "$(partition_sha "$4")" = {companion_hash}
    test "$(blockdev --getsize64 "$2")" = {common["BYTES"]}
    test "$(blockdev --getsize64 "$3")" = {other_size}
    case "$(partition_sha "$2")" in {vendor[0]}|{vendor[1]}) ;; *) exit 1 ;; esac
    case "$(partition_sha "$3")" in {other[0]}|{other[1]}) ;; *) exit 1 ;; esac
    ;;
vendor) sync; test "$(partition_sha "$2")" = {vendor[1]} ;;
{second}) sync; test "$(partition_sha "$2")" = {other[1]} ;;
*) exit 1 ;;
esac
'''.encode()


def build(archive, vendor, odm, staged, output, system=None):
    common = runpy.run_path(str(HERE / "package-rc9-tee-trace.py"))
    policy = runpy.run_path(str(SIGNING / "stage-rc9-teegris.py"))
    sparse = runpy.run_path(str(SIGNING / "build-monster-root-transfer.py"))
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    cert, key = (HERE.parent / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    with ZipFile(archive) as source:
        updater = source.read(support["UPDATER"])
    if sha256(updater).hexdigest() != support["UPDATER_SHA"] or sha256(signing["cert_der"](cert)).hexdigest() != support["OWNER_CERT_SHA"]:
        raise ValueError("Expected the tested updater and pinned owner certificate")
    audio_usb = system is not None
    second, companion = ("system", "odm") if audio_usb else ("odm", "system")
    label, marker = ("audio-usb", "AUDIO_USB") if audio_usb else ("apex-lookup", "APEX_LOOKUP")
    records = {part: json.loads((staged / f"{part}-receipt.json").read_bytes()) for part in ("vendor", second)}
    if audio_usb:
        if any(records[part].get("audio_usb") is not True for part in ("vendor", second)):
            raise ValueError("Expected the matching RC9 audio and secure ADB inputs")
        images = (
            ("vendor", vendor, common["BYTES"], "15afd28b1d776df6f2fd7847c6f3c131c7c3fceb03dc6f6841f30ba24e4a085f",
             records["vendor"]["vendor_sha256"]),
            ("system", system, 807_600_128, common["SF_GPU_SYSTEM"], records["system"]["system_sha256"]),
        )
    else:
        if (records["vendor"]["changed_file"] != "/etc/selinux/plat_pub_versioned.cil"
                or records["odm"]["enforcing_gate_passed"] is not True):
            raise ValueError("Missing the staged policy source and enforcing policy verification")
        images = (
            ("vendor", vendor, common["BYTES"], common["DALVIK_VENDOR"], records["vendor"]["vendor_sha256"]),
            ("odm", odm, 4_239_360, policy["SERVICE_ODM_HASH"], records["odm"]["image_sha256"]),
        )
    outputs = []
    with tempfile.TemporaryDirectory(prefix="rc9-apex-zip-", dir=output) as folder:
        scratch = Path(folder)
        parts = []
        for part, original, size, before, after in images:
            directory = scratch / part
            directory.mkdir()
            ranges, positions, hashes = sparse["compare"](original, staged / f"{part}.img", directory, image_bytes=size)
            if hashes != (before, after):
                raise ValueError(f"Inconsistent {part} baseline or build receipt")
            parts.append((part, ranges, positions, hashes))
        for index, action in enumerate(("install", "rollback")):
            name = f"SM-G998B-RC9-{label}-{action}-owner-signed.zip"
            package_path = scratch / name
            helper = guard(parts, index, common, audio_usb)
            subprocess.run(["sh", "-n"], input=helper, check=True)
            script = f'''getprop("ro.product.device") == "p3s" || abort("Unexpected device");
getprop("ro.boot.em.model") == "SM-G998B" || abort("Unexpected model");
getprop("ro.boot.bootloader") == "G998BXXSJHZC2" || abort("Unexpected bootloader");
getprop("ro.twrp.version") == "3.7.1_12-Chiclet_v2" || abort("Unexpected recovery");
assert(package_extract_file("{HELPER}", "/tmp/{HELPER}"));
run_program("/sbin/sh", "/tmp/{HELPER}", "check", map_partition("vendor"), map_partition("{second}"), map_partition("{companion}")) == "0" || abort("RC9 baseline or mount state mismatch");
'''
            receipt = {"owner_cms_verified": True, "partitions": {}}
            with ZipFile(package_path, "x", compression=ZIP_STORED) as package:
                package.writestr(support["UPDATER"], updater)
                package.writestr(support["CERTIFICATE"], cert.read_bytes())
                package.writestr(HELPER, helper)
                for part, ranges, positions, hashes in parts:
                    transfer, payload, blocks = sparse["compressed_transfer"](ranges, positions[1 - index], scratch / part)
                    package.writestr(f"{part}.transfer.list", transfer.encode())
                    package.writestr(f"{part}.patch.dat", b"")
                    package.write(payload, f"{part}.new.dat.br")
                    check = f'run_program("/sbin/sh", "/tmp/{HELPER}", "{part}", map_partition("{part}")) == "0"'
                    change = f'block_image_update(map_partition("{part}"), package_extract_file("{part}.transfer.list"), "{part}.new.dat.br", "{part}.patch.dat")'
                    script += f'ifelse({check}, ui_print("{part} already verified"), assert({change}));\nassert({check});\n'
                    receipt["partitions"][part] = {"before": hashes[index], "after": hashes[1 - index], "blocks": blocks}
                script += f'ui_print("P3S_RC9_{marker}_{action.upper()}_VERIFIED");\n'
                package.writestr(support["EDIFY"], script.encode())
            signed = signing["sign_zip"](package_path, key, cert)
            receipt["archive_sha256"] = support["verify_cms"](package_path, cert, signed, scratch)
            with ZipFile(package_path) as package:
                if package.testzip():
                    raise ValueError("Signed package CRC verification failed")
            receipt_path = scratch / f"{name}.receipt.json"
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            outputs.extend((package_path, receipt_path))
            print(name, json.dumps(receipt))
        if any((output / path.name).exists() for path in outputs):
            raise FileExistsError("Use a new output directory")
        for path in outputs:
            path.rename(output / path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("archive", "vendor", "staged", "output"):
        parser.add_argument(f"--{argument}", required=True, type=Path)
    baseline = parser.add_mutually_exclusive_group(required=True)
    baseline.add_argument("--odm", type=Path)
    baseline.add_argument("--system", type=Path)
    build(**vars(parser.parse_args()))
