#!/usr/bin/env python3
"""Consolidate the verified RC10 System, Vendor and ODM updates for p3s."""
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
TEMPLATE = "SM-G998B-Monster-ColorOS-17-RC10-owner-signed.zip"
TEMPLATE_SHA = "6bac0f4bafd5c0856f865e8a4d506ceb1470dfb1ffed6813544b1d557f414bc3"
ARCHIVE = "SM-G998B-Monster-ColorOS-17-RC10-r2-owner-signed.zip"
IMAGES = {
    "system": "73f3ba04380db01b79c13c64b7ee70bbe892557a026425cad2d20333b8960407",
    "vendor": "8b13b03b5b41f5e08e61c5f3e1d75112bcf59edc2b183101b11b399c68472f99",
    "odm": "bdaaf58296ad6f54ae10432bdabaa7c74ec1a192d2f0e7941caf79d15e730af8",
}
POLICY_SHA = "727c123fb971d9264912929150fb0c8e2dcc1649291483f26d7b7a65be0ab1e2"


def build(args):
    previous = runpy.run_path(str(HERE / "build-rc10-handset.py"))
    base = runpy.run_path(str(HERE / "build-rc9-reinstall.py"))
    source = args.template
    if source.name != TEMPLATE:
        raise ValueError("Use the original owner-signed RC10 checkpoint")
    with ZipFile(source) as archive:
        baseline = json.loads(archive.read(base["MANIFEST"]))["partitions"]
    if not set(IMAGES).issubset(baseline):
        raise ValueError("Original RC10 partition manifest is incomplete")
    expected = {
        name: {**entry, "sha256": IMAGES.get(name, entry["sha256"])}
        for name, entry in baseline.items()
    }
    if previous["read_measurement"](args.evidence) != expected:
        raise ValueError("The proposed archive differs from the handset partition measurements")

    paths = {name: getattr(args, name) for name in IMAGES}
    for name, path in paths.items():
        if path.stat().st_size != expected[name]["bytes"] or base["digest_file"](path) != IMAGES[name]:
            raise ValueError(f"Invalid verified {name} image")
    policy = subprocess.check_output(
        ["debugfs", "-R", "cat /etc/selinux/precompiled_sepolicy", paths["odm"]],
        stderr=subprocess.DEVNULL,
    )
    if sha256(policy).hexdigest() != POLICY_SHA:
        raise ValueError("Unexpected SELinux policy in the verified ODM")

    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rc10-r2-policy-", dir=args.output) as folder:
        path = Path(folder) / "precompiled_sepolicy"
        path.write_bytes(policy)
        subprocess.run(
            [HERE.parent / "policy-release/check-release-policy", path, "--require-enforcing"],
            check=True,
        )

    base["build_from_template"](
        SimpleNamespace(source=source, output=args.output, **paths),
        name=ARCHIVE,
        source_sha=TEMPLATE_SHA,
        image_hashes=IMAGES,
        receipt_fields={
            "release_variant": "RC10-r2-verified-sms-charging-media",
            "handset_partition_hashes_matched": True,
            "odm_policy_sha256": POLICY_SHA,
            "super_logical_metadata_recreated": True,
            "verified_updates": [
                "sms_destination_fallback",
                "sms_inbound_startup",
                "charging_indicator_and_animation",
                "mali_driver_compatibility",
                "media_binder_buffer_policy",
            ],
        },
        source_scope=previous["SCOPE"],
        scope=previous["SCOPE"],
        source_completion=previous["COMPLETION"],
        completion=b"P3S_MONSTER_COLOROS_RC10_R2_CONSOLIDATED_COMPLETE",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("template", "evidence", "system", "vendor", "odm", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    build(parser.parse_args())
