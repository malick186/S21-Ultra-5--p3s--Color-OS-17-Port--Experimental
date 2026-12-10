#!/usr/bin/env python3
"""Assemble the exact SM-G998B handset checkpoint as the owner-signed RC10 installer."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
NAME = "SM-G998B-Monster-ColorOS-17-RC10-owner-signed.zip"
SOURCE = "SM-G998B-Monster-ColorOS-17-RC9-consolidated-r4-owner-signed.zip"
SOURCE_SHA = "2efe215d0f0d91af920441b887d6553b8db23e2977f671e4c9bb0154bfdf1e97"
SCOPE = "monster-c2-twrp-coloros-rc9-checkpoint"
SOURCE_COMPLETION = b"P3S_MONSTER_COLOROS_RC9_CONSOLIDATED_COMPLETE"
COMPLETION = b"P3S_MONSTER_COLOROS_RC10_CONSOLIDATED_COMPLETE"
POLICY_SHA = "9bc31fecaf8109b3eaa62936816abfa03fca95cdabd9d5f50e14e06658ad381c"
CHANGES = {
    "system": ("SM-G998B-RC9-r4-ims-separate-uid/volte-tone-callback-images/system.img",
               "b7948e0e34ab8b6ad1ebadce12f3c5b21f8c9cb0c02bfa8c15dde5178dbb20ad"),
    "odm": ("SM-G998B-RC9-r4-ims-separate-uid/exynos-bridge-peer-images/odm.img",
            "dca6f5ccc80d413cabf327ecc1c7286b4a989a52b72714058cf0ed958036ea40"),
    "product": ("SM-G998B-RC10-measured-images/product.img",
                "dcce39ef2d97cd8755de075bb634d6a6876d61791033f6f8261286e42e1fabb0"),
    "vendor": ("SM-G998B-RC10-measured-images/vendor.img",
               "f0e5efb11705c3e53f1a7c21ad60875b31fbe613470c32544c454238fe38c134"),
}


def read_measurement(evidence):
    pattern = r"(?m)^(\w+) (\d+)\s*\n([a-f0-9]{64})  /dev/block/(?:mapper|by-name)/\1$"
    entries = re.findall(pattern, evidence.read_text(encoding="utf-8-sig"))
    measured = {part: {"bytes": int(size), "sha256": digest} for part, size, digest in entries}
    if len(entries) != 14 or len(measured) != 14:
        raise ValueError("Expected the 14 distinct handset partition readbacks")
    return measured


def build(releases, evidence, output):
    base = runpy.run_path(str(HERE / "build-rc9-reinstall.py"))
    source = releases / SOURCE
    with ZipFile(source) as archive:
        actual = json.loads(archive.read(base["MANIFEST"]))["partitions"]

    paths = {part: releases / path for part, (path, _) in CHANGES.items()}
    changed = {part: digest for part, (_, digest) in CHANGES.items()}
    expected = {part: {**entry, "sha256": changed.get(part, entry["sha256"])}
                for part, entry in actual.items()}
    if read_measurement(evidence) != expected:
        raise ValueError("The RC10 file set does not match all handset partition measurements")

    output.mkdir(parents=True, exist_ok=True)
    policy = subprocess.check_output(
        ["debugfs", "-R", "cat /etc/selinux/precompiled_sepolicy", paths["odm"]],
        stderr=subprocess.DEVNULL,
    )
    if sha256(policy).hexdigest() != POLICY_SHA:
        raise ValueError("Unexpected compiled SELinux policy in the measured ODM")
    with tempfile.TemporaryDirectory(prefix="rc10-policy-", dir=output) as directory:
        local = Path(directory) / "precompiled_sepolicy"
        local.write_bytes(policy)
        subprocess.run(
            [HERE.parent / "policy-release/check-release-policy", local, "--require-enforcing"],
            check=True,
        )

    base["build_from_template"](
        SimpleNamespace(source=source, output=output, **paths),
        name=NAME, source_sha=SOURCE_SHA, image_hashes=changed,
        receipt_fields={
            "release_variant": "RC10-handset-checkpoint",
            "handset_partition_hashes_matched": True,
            "odm_policy_sha256": POLICY_SHA,
            "super_logical_metadata_recreated": True,
        },
        source_scope=SCOPE, scope=SCOPE, source_completion=SOURCE_COMPLETION, completion=COMPLETION,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("releases", "evidence", "output"):
        parser.add_argument(f"--{option}", required=True, type=Path)
    build(**vars(parser.parse_args()))
