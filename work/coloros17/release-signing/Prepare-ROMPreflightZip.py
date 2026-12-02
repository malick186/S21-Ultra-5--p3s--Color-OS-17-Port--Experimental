#!/usr/bin/env python3
"""Package the exact installer checks as an owner-signed smoke test."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from zipfile import ZipFile


UPDATER = "META-INF/com/google/android/update-binary"
SCRIPT = "META-INF/com/google/android/updater-script"
DEVICE_CHECK = "p3s-owner-device-check.sh"
MARKER = "P3S_OWNER_ROM_DEVICE_PREFLIGHT_CLEAR"
RC2_MARKER = "P3S_OWNER_ROM_RC2_PREFLIGHT_CLEAR"
RC3_MARKER = "P3S_OWNER_ROM_RC3_PREFLIGHT_CLEAR"
RC3_TWRP_MARKER = "P3S_OWNER_ROM_RC3_TWRP_PREFLIGHT_CLEAR"
RC4_MARKER = "P3S_OWNER_ROM_RC4_PREFLIGHT_CLEAR"
RC7_MARKER = "P3S_OWNER_ROM_RC7_PREFLIGHT_CLEAR"
MONSTER_RC8_MARKER = "P3S_MONSTER_COLOROS_RC8_PREFLIGHT_CLEAR"
MONSTER_RC9_MARKER = "P3S_MONSTER_COLOROS_RC9_PREFLIGHT_CLEAR"


def build(rom, output, key, certificate):
    with ZipFile(rom) as original:
        script = original.read(SCRIPT).decode()
        engine = original.read(UPDATER)
        check = original.read(DEVICE_CHECK)
        scope = json.loads(original.read("p3s-image-manifest.json"))["scope"]
        package_certificate = original.read("META-INF/com/android/otacert")
    markers = {"owner-unlocked-recovery-candidate": MARKER, "owner-unlocked-legacy-c2-rc2": RC2_MARKER,
               "owner-unlocked-legacy-c2-rc3": RC3_MARKER, "owner-unlocked-legacy-c2-rc4": RC4_MARKER,
               "owner-unlocked-legacy-c2-rc7": RC7_MARKER, "monster-c2-twrp-coloros-rc8-test": MONSTER_RC8_MARKER,
               "monster-c2-twrp-coloros-rc9-test": MONSTER_RC9_MARKER}
    if scope not in markers or package_certificate != certificate.read_bytes():
        raise ValueError("The ROM archive and smoke test must share the approved scope and owner certificate")
    marker = markers[scope]
    if b"unexpected TWRP build" in check:
        receipt = json.loads(rom.with_suffix(rom.suffix + ".receipt.json").read_text(encoding="utf-8-sig"))
        if (scope != "owner-unlocked-legacy-c2-rc3" or receipt["scope"] != scope
                or receipt["installer_revision"] != 4 or receipt["recovery_flavor"] != "twrp"
                or receipt["recovery_guard_sha256"] != hashlib.sha256(check).hexdigest()):
            raise ValueError("The TWRP-specific smoke must use the exact guarded RC3 derivative")
        marker = RC3_TWRP_MARKER
    preflight, boundary, _ = script.partition("assert(update_dynamic_partitions(")
    if not boundary or "Device checks failed before writes" not in preflight:
        raise ValueError("The recovery installer is missing its read-only check boundary")
    if preflight.count("package_extract_file(") != 1 or preflight.count("run_program(") != 1:
        raise ValueError("Unexpected operations before the first partition update")
    if f'/tmp/{DEVICE_CHECK}' not in preflight or '"check")' not in preflight:
        raise ValueError("The preflight does not run the supplied read-only helper")
    with ZipFile(output, "x") as smoke:
        smoke.writestr(UPDATER, engine)
        smoke.writestr(DEVICE_CHECK, check)
        smoke.writestr(SCRIPT, preflight + f'ui_print("{marker}");\n')
    signer = runpy.run_path(str(Path(__file__).with_name("ota-sign.py")))
    signed = signer["sign_zip"](output, key, certificate)
    contents = output.read_bytes()
    archive_sha = hashlib.sha256(contents).hexdigest()
    if scope in {"owner-unlocked-legacy-c2-rc7", "monster-c2-twrp-coloros-rc8-test", "monster-c2-twrp-coloros-rc9-test"}:
        with ZipFile(output) as smoke:
            if smoke.testzip() is not None or len(smoke.infolist()) != 3:
                raise ValueError("The signed preflight pre-write members failed readback")
            signature = smoke.comment
        footer_size = len(signature)
        if (signature[-6:] != struct.pack("<HHH", footer_size, 0xffff, footer_size)
                or signed["signed_bytes"] != len(contents) - footer_size - 2):
            raise ValueError("The preflight signature envelope does not cover its exact bytes")
        with tempfile.TemporaryDirectory(prefix="p3s-preflight-cms-") as temporary:
            envelope = Path(temporary) / "signature.der"
            envelope.write_bytes(signature[:-6])
            subprocess.run(["openssl", "cms", "-verify", "-binary", "-noverify", "-nointern", "-verify_retcode",
                            "-inform", "DER", "-in", str(envelope), "-certfile", str(certificate),
                            "-content", "/dev/stdin", "-out", "/dev/null"],
                           input=contents[:signed["signed_bytes"]], check=True)
        receipt = {"archive_sha256": archive_sha, "bytes": len(contents), "marker": marker, "signer": signed}
        with output.with_suffix(".zip.receipt.json").open("x") as stream:
            stream.write(json.dumps(receipt, indent=2) + "\n")
    print(f"{output.name} {archive_sha}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rom", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("private_key", type=Path)
    parser.add_argument("public_certificate", type=Path)
    args = parser.parse_args()
    build(args.rom, args.output, args.private_key, args.public_certificate)
