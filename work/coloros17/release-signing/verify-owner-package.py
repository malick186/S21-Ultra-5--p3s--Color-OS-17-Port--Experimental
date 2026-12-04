#!/usr/bin/env python3
"""Independently verify the actual owner-signed ZIP without copying it."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from zipfile import ZipFile


def verify(path, certificate, signed_chunk_observer=None):
    receipt = json.loads(path.with_suffix(path.suffix + ".receipt.json").read_text())
    cert_der = subprocess.check_output(["openssl", "x509", "-in", str(certificate), "-outform", "DER"])
    cert_sha = hashlib.sha256(cert_der).hexdigest()
    if cert_sha != receipt["signer"]["certificate_sha256"]:
        raise ValueError("The approved public certificate differs from the signing receipt")
    updater = "META-INF/com/google/android/"
    with ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("The signed archive has a repeated entry name")
        if archive.read("META-INF/com/android/otacert") != certificate.read_bytes():
            raise ValueError("The packaged owner certificate differs from the approved certificate")
        manifest = json.loads(archive.read("p3s-image-manifest.json"))
        if manifest != {"scope": receipt["scope"], "partitions": receipt["partitions"]}:
            raise ValueError("The public archive receipt differs from the signed image manifest")
        approved_lanes = {
            "owner-unlocked-recovery-candidate": 0,
            "owner-unlocked-legacy-c2-rc2": 2,
            "owner-unlocked-legacy-c2-rc3": 2,
            "owner-unlocked-legacy-c2-rc4": 2,
            "owner-unlocked-legacy-c2-rc5": 2,
            "owner-unlocked-legacy-c2-rc6": 2,
            "owner-unlocked-legacy-c2-rc7": 2,
            "monster-c2-twrp-coloros-rc8-test": 2,
            "monster-c2-twrp-coloros-rc9-test": 2,
            "monster-c2-twrp-coloros-rc9-checkpoint": 2,
        }
        if (approved_lanes.get(manifest["scope"]) != receipt["vbmeta_flags"]
                or not receipt["recovery_installer_included"]):
            raise ValueError("The archive is missing the owner-unlocked installation path")
        release_revisions = {"owner-unlocked-legacy-c2-rc5": 6, "owner-unlocked-legacy-c2-rc6": 7,
                             "owner-unlocked-legacy-c2-rc7": 8, "monster-c2-twrp-coloros-rc8-test": 9,
                             "monster-c2-twrp-coloros-rc9-test": 10,
                             "monster-c2-twrp-coloros-rc9-checkpoint": 11}
        expected_revision = release_revisions.get(manifest["scope"])
        if expected_revision is not None and receipt.get("installer_revision") != expected_revision:
            raise ValueError(f"The archive scope requires installer revision {expected_revision}")
        script = archive.read(updater + "updater-script").decode()
        helper = archive.read("p3s-owner-device-check.sh")
        subprocess.run(["sh", "-n"], input=helper, check=True)
        check, update = script.index('"check") == "0"'), script.index("update_dynamic_partitions(")
        if manifest["scope"] in {"monster-c2-twrp-coloros-rc8-test", "monster-c2-twrp-coloros-rc9-test",
                                 "monster-c2-twrp-coloros-rc9-checkpoint"}:
            physical = re.findall(r'package_extract_file\("([^"]+)",\s*"(/dev/block/[^"]+)"\)', script)
            if (physical != [("vendor_boot.img", "/dev/block/by-name/vendor_boot")]
                    or not check < update < script.index('package_extract_file("vendor_boot.img"')
                    or "3.7.1_12-Chiclet_v2" not in script):
                raise ValueError("The MonsterROM installer must gate writes and preserve the boot trust chain")
        elif not check < update < script.index('package_extract_file("vbmeta.img"'):
            raise ValueError("The signed installer must gate writes and apply top VBMeta last")
        if "format(" in script or 'package_extract_file("recovery.img"' in script:
            raise ValueError("The signed ROM installer would format userdata or change its owner recovery")
        signature = archive.comment
    length, marker, comment_size = struct.unpack("<HHH", signature[-6:])
    if length != comment_size or marker != 0xffff or comment_size != len(signature):
        raise ValueError("The recovery signature footer failed independent validation")
    prefix = path.stat().st_size - comment_size - 2
    if prefix != receipt["signer"]["signed_bytes"]:
        raise ValueError("The recovery signature covers a different byte range")
    stream_digest = hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix="p3s-owner-cms-") as directory:
        envelope = Path(directory) / "signature.der"
        envelope.write_bytes(signature[:-6])
        command = ["openssl", "cms", "-verify", "-binary", "-noverify", "-nointern", "-verify_retcode",
                   "-inform", "DER", "-in", str(envelope), "-certfile", str(certificate),
                   "-content", "/dev/stdin", "-out", "/dev/null"]
        with path.open("rb") as stream, subprocess.Popen(command, stdin=subprocess.PIPE) as verifier:
            with verifier.stdin:
                remaining = prefix
                while remaining:
                    data = stream.read(min(remaining, 1 << 20))
                    if not data:
                        raise ValueError("Unexpected end of the signed archive prefix")
                    verifier.stdin.write(data)
                    stream_digest.update(data)
                    if signed_chunk_observer is not None:
                        signed_chunk_observer(data)
                    remaining -= len(data)
            if verifier.wait():
                raise ValueError("Independent OpenSSL CMS verification rejected the owner signature")
            if stream_digest.hexdigest() != receipt["signer"]["signed_prefix_sha256"]:
                raise ValueError("The signed prefix SHA-256 differs from the signing receipt")
            suffix = stream.read()
            if suffix != struct.pack("<H", comment_size) + signature:
                raise ValueError("The independently read archive tail differs from recovery's signature envelope")
            stream_digest.update(suffix)
    output = {
        "model": receipt["model"],
        "archive": path.name,
        "archive_bytes": path.stat().st_size,
        "archive_sha256": stream_digest.hexdigest(),
        "owner_certificate_sha256_der": cert_sha,
        "official_openssl_detached_cms_verified_with_exact_owner_certificate": True,
        "avb_flags": receipt["vbmeta_flags"],
        "payload_partitions": len(manifest["partitions"]),
        "scope": manifest["scope"],
    }
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("certificate", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = verify(args.archive, args.certificate)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(f"{result['archive_sha256']}  {result['archive']}")


if __name__ == "__main__":
    main()
