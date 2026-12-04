#!/usr/bin/env python3
"""Build one owner-signed RC9 reinstall ZIP from the verified handset images."""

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
NAME = "SM-G998B-Monster-ColorOS-17-RC9-consolidated-r3-owner-signed.zip"
BASELINE = "f74e82b769edaa12363c28952d8a33d1955ce50401716c6307df8d39ae80ed0d"
SCOPE = "monster-c2-twrp-coloros-rc9-checkpoint"
COMPLETION = b"P3S_MONSTER_COLOROS_RC9_CONSOLIDATED_COMPLETE"
POLICY = "a15d424cb6f900614cf1ed89529707596a0761628e77b8954984d0a0486ceeb2"
IMAGES = {
    "system": ("SM-G998B-RC9-a2dp-control-20261204/system.img",
               "a27bfae250540e8dd41db6baf8fa730b3dacb890ede8b9d61c889614f5ade8f1",
               "a2dp-control-system-readback.txt"),
    "vendor": ("SM-G998B-RC9-a2dp-provider-hidl-20261204/vendor.img",
               "e6da79d9235e2417fc78a09f398d4e177e2ed76eb60d436a4c16d98d1a9887ad",
               "a2dp-provider-vendor-readback.txt"),
    "odm": ("SM-G998B-RC9-a2dp-fmq-20261204/odm.img",
            "cb667ef5df5e468ee45e710362e974d170635b5c9f7c9dc9215353f8643a2727",
            "a2dp-fmq-odm-odm-readback.txt"),
    "system_ext": ("SM-G998B-RC9-oplus-api-property-20261204/system_ext.img",
                   "6077fa858094704a251822ce96ea0a4b77c5ba9e53de619934970970cd97b45f",
                   "oplus-api-property-system_ext-readback.txt"),
    "product": ("SM-G998B-RC9-battery-health-rro-20261204/product.img",
                "e5e31bc8453603c0c5eff58c31098914df7b7def5f197954017abc294d16942f",
                "battery-health-rro-product-readback.txt"),
    "my_product": ("SM-G998B-RC9-bluetooth-unicast-20261204/my_product.img",
                   "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756",
                   "bluetooth-unicast-my_product-readback.txt"),
    "vendor_boot": ("SM-G998B-RC9-battery-voltage-20261204/owner-signed/vendor_boot.img",
                    "dd16d1ce2a9bc49f513bc2b619575f527acc94d50d00fd4828e48ad56b0aca9c",
                    "battery-voltage-reporting-vendor_boot-readback.txt"),
}


def require_evidence(directory, filename, markers):
    text = (directory / filename).read_text(encoding="utf-8-sig")
    if any(marker not in text for marker in markers):
        raise ValueError(f"Missing verified result in {filename}")


def build(releases, evidence, output, payload_cache=None):
    base = runpy.run_path(str(HERE / "build-rc9-reinstall.py"))
    source = releases / NAME.replace("consolidated-r3", "consolidated-r2")
    receipt = json.loads(source.with_suffix(".zip.receipt.json").read_bytes())
    with ZipFile(source) as archive:
        manifest = json.loads(archive.read(base["MANIFEST"]))
        if manifest["partitions"] != receipt["partitions"] or len(manifest["partitions"]) != 14:
            raise ValueError("The consolidated RC9 baseline does not match its signed layout")

    paths = {part: releases / data[0] for part, data in IMAGES.items()}
    hashes = {part: data[1] for part, data in IMAGES.items()}
    for part, (_, digest, trace) in IMAGES.items():
        device = f"/dev/block/{'by-name' if part == 'vendor_boot' else 'mapper'}/{part}"
        require_evidence(evidence, trace, (f"{digest}  {device}",))
    require_evidence(evidence, "bluetooth-a2dp-permanent-boot.txt",
                     ("MODEL=SM-G998B BOOT=1 SELINUX=Enforcing", POLICY, "SHARED_DCIM_READ_OK"))
    require_evidence(evidence, "bluetooth-a2dp-permanent-playback-android.txt",
                     ("A2DP_PLAYBACK_PASS route_type=8 saw_a2dp=true completed=true error=0",
                      "Bluetooth crashed 0 times"))
    require_evidence(evidence, "bluetooth-a2dp-permanent-speaker.txt",
                     ("route_type=2 saw_a2dp=false completed=true error=0",))
    require_evidence(evidence, "bluetooth-a2dp-permanent-call.txt",
                     ("mCallState=0", "Owner confirmed two-way audio"))

    policy = subprocess.check_output(["debugfs", "-R", "cat /etc/selinux/precompiled_sepolicy", paths["odm"]],
                                     stderr=subprocess.DEVNULL)
    if sha256(policy).hexdigest() != POLICY:
        raise ValueError("Unexpected compiled SELinux policy in the final ODM image")
    with tempfile.TemporaryDirectory(prefix="rc9-r3-policy-") as directory:
        check = Path(directory) / "precompiled_sepolicy"
        check.write_bytes(policy)
        subprocess.run([HERE.parent / "policy-release/check-release-policy", check, "--require-enforcing"],
                       check=True)

    precompressed = {}
    if payload_cache is not None:
        for part, digest in hashes.items():
            candidate = payload_cache / f"{part}-{digest}.new.dat.br"
            if candidate.is_file():
                precompressed[part] = candidate

    fields = {
        "release_variant": "consolidated-r3",
        "verified_replacement_partitions": hashes,
        "odm_policy_sha256": POLICY,
        "persistent_touch_fix_included": True,
        "side_key_latency_fix_included": True,
        "bluetooth_classic_a2dp_verified": True,
        "phone_speaker_verified": True,
        "two_way_sim_call_verified": True,
        "component_boot_selinux": "Enforcing",
        "super_logical_metadata_recreated": True,
    }
    base["build_from_template"](
        SimpleNamespace(source=source, output=output, **paths), name=NAME, source_sha=BASELINE,
        image_hashes=hashes, receipt_fields=fields, source_scope=SCOPE, scope=SCOPE,
        source_completion=COMPLETION, completion=COMPLETION, precompressed=precompressed,
        raw_partitions=("vendor_boot",),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("releases", "evidence", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--payload-cache", type=Path)
    build(**vars(parser.parse_args()))
