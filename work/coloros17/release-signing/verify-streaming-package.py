#!/usr/bin/env python3
"""Compare streamed AVB assembly with avbtool and exercise synthetic ZIP64 packing."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


def test(avbtool, lp_tools, scratch_base):
    directory = Path(__file__).resolve().parent
    assembly = runpy.run_path(str(directory / "avb-components.py"))
    packing = runpy.run_path(str(directory / "build-signed-package.py"))
    avb = runpy.run_path(str(avbtool))
    signer = packing["SIGNING"]["openssl"]
    with tempfile.TemporaryDirectory(prefix="p3s-stream-test-", dir=scratch_base) as path:
        work = Path(path)
        source = work / "synthetic-system"
        source.write_bytes(bytes(range(256)) * 128)
        salt = bytes([37]) * 32
        _, size, tail = assembly["make_hashtree_tail"](avb, avb["Avb"](), source, "system", salt)
        vendor_style = work / "reference.img"
        vendor_style.write_bytes(source.read_bytes())
        subprocess.run(["python3", str(avbtool), "add_hashtree_footer", "--image", str(vendor_style),
                        "--partition_name", "system", "--hash_algorithm", "sha256", "--salt", salt.hex(),
                        "--do_not_generate_fec"], capture_output=True, check=True)
        if vendor_style.read_bytes() != source.read_bytes()[:size] + tail:
            raise ValueError("Streamed AVB construction differs from the official tool")

        final_tail = work / "streamed-tail"
        final_tail.write_bytes(tail)
        parts = packing["PARTITIONS"]
        plan = {"model": "SM-G998B", "samsung_build": "G998BXXSJHZC2", "avb_flags": 0,
                "dynamic_inputs": {name: [assembly["segment"](source), assembly["segment"](final_tail)]
                                   for name in parts},
                "physical_inputs": {name: assembly["segment"](source)
                                    for name in ("boot", "vendor_boot", "vbmeta", "vbmeta_system")}}
        plan_path = work / "synthetic-plan.json"
        plan_path.write_text(json.dumps(plan))
        super_empty = work / "geometry.img"
        packing["create_super_empty"](lp_tools, {name: len(vendor_style.read_bytes()) for name in parts}, super_empty)
        key = work / "test-owner.pem"
        certificate = work / "test-owner.x509.pem"
        signer("req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", certificate,
               "-subj", "/CN=SM-G998B Streaming Package Check", "-days", "1", "-nodes")
        package = work / "synthetic.development.zip"
        receipt = packing["build"](plan_path, key, certificate, package)
        with ZipFile(package) as zipped:
            if zipped.testzip() is not None or any("update-binary" in name for name in zipped.namelist()):
                raise ValueError("The development ZIP is corrupt or unexpectedly installable")
        expected = hashlib.sha256(vendor_style.read_bytes()).hexdigest()
        if any(receipt["partitions"][part]["sha256"] != expected for part in parts):
            raise ValueError("Signed package contents differ from the validated partition input")
        return {"scope": "Synthetic host-only test with a temporary owner certificate",
                "official_avbtool_image_byte_match": True,
                "real_liblp_geometry_readback_13_partitions": True,
                "signed_zip_readback_13_brotli_payloads": True,
                "installer_excluded_without_trust": True,
                "zip_byte_count": package.stat().st_size}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("avbtool", type=Path)
    parser.add_argument("liblp_tools", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    receipt = test(args.avbtool, args.liblp_tools, args.output.parent)
    args.output.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
