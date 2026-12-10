#!/usr/bin/env python3
"""Package the measured post-r3 handset images as a single owner-signed RC9 installer."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
PREFIX = "SM-G998B-Monster-ColorOS-17-RC9-consolidated"
NAME = f"{PREFIX}-r4-owner-signed.zip"
BASELINE = "d767544663bb7b57bbe739be969af4f4a670d3a859cb13c3fe93312716e74473"
SCOPE = "monster-c2-twrp-coloros-rc9-checkpoint"
COMPLETION = b"P3S_MONSTER_COLOROS_RC9_CONSOLIDATED_COMPLETE"
POLICY = "7d8b1811d424707bab5d6fa9058203744c37803915086c568029e6df6d480296"
IMAGES = {
    "system": (
        "SM-G998B-RC9-fingerprint-enrollment-stage-20261204/system.img",
        "9ad89e1d849936f051e8348d711b6d719e29789cf647611572437f62e448c1f4",
        "fingerprint-enrollment-system-readback.txt",
    ),
    "vendor": (
        "SM-G998B-RC9-vibrator-duration-20261204/vendor.img",
        "17f87867e6106f43493901d502d86567587513027e1127e33acbb98a86f61255",
        "vibrator-duration-vendor-readback.txt",
    ),
    "odm": (
        "SM-G998B-RC9-fingerprint-visibility-20261204/odm.img",
        "75484d062a19bd422e508c233a4b279a0f4d07134f7c497f27aaf53c0332af7f",
        "fingerprint-visibility-odm-odm-readback.txt",
    ),
    "system_ext": (
        "SM-G998B-RC9-fingerprint-visibility-geometry-20261204/system_ext.img",
        "865e58137aa229ab10ac1d9783f27b1316a8da3f15dfa739044607e11686f57b",
        "fingerprint-visibility-geometry-system-ext-system_ext-readback.txt",
    ),
    "product": (
        "SM-G998B-RC9-udfps-geometry-20261204/product.img",
        "a028b62b31d38cdf4a067efe80ff0cce131d691927e49f1462ef7249a8da027d",
        "udfps-geometry-product-product-readback.txt",
    ),
}


def build(releases, evidence, output):
    base = runpy.run_path(str(HERE / "build-rc9-reinstall.py"))
    source = releases / f"{PREFIX}-r3-owner-signed.zip"
    receipt = json.loads(source.with_suffix(".zip.receipt.json").read_bytes())
    with ZipFile(source) as archive:
        manifest = json.loads(archive.read(base["MANIFEST"]))
    if manifest["partitions"] != receipt["partitions"] or len(manifest["partitions"]) != 14:
        raise ValueError("The r3 manifest does not match the release receipt")

    paths = {}
    hashes = {}
    for part, (relative, digest, filename) in IMAGES.items():
        readback = (evidence / filename).read_text(encoding="utf-8-sig").splitlines()
        if f"{digest}  /dev/block/mapper/{part}" not in readback:
            raise ValueError(f"Missing on-device readback for {part}")
        paths[part] = releases / relative
        hashes[part] = digest

    policy = subprocess.check_output(
        ["debugfs", "-R", "cat /etc/selinux/precompiled_sepolicy", paths["odm"]],
        stderr=subprocess.DEVNULL,
    )
    if sha256(policy).hexdigest() != POLICY:
        raise ValueError("Unexpected compiled SELinux policy in the measured ODM")
    with tempfile.TemporaryDirectory(prefix="rc9-r4-policy-", dir=output) as directory:
        check = Path(directory) / "precompiled_sepolicy"
        check.write_bytes(policy)
        subprocess.run(
            [HERE.parent / "policy-release/check-release-policy", check, "--require-enforcing"],
            check=True,
        )

    base["build_from_template"](
        SimpleNamespace(source=source, output=output, **paths),
        name=NAME,
        source_sha=BASELINE,
        image_hashes=hashes,
        receipt_fields={
            "release_variant": "consolidated-r4",
            "verified_replacement_partitions": hashes,
            "odm_policy_sha256": POLICY,
            "super_logical_metadata_recreated": True,
        },
        source_scope=SCOPE,
        scope=SCOPE,
        source_completion=COMPLETION,
        completion=COMPLETION,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("releases", "evidence", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    build(**vars(parser.parse_args()))
