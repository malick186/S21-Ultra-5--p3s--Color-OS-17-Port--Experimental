#!/usr/bin/env python3
"""Package the verified RC9 Qualcomm property fallback and its exact rollback."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess


HERE = Path(__file__).resolve().parent
SIGNING = HERE.parent / "release-signing"
VENDOR = "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545"


def build(updater, source, staged, output):
    patch = runpy.run_path(str(SIGNING / "stage-rc9-qperformance-prop-fallback.py"))
    stage = runpy.run_path(str(SIGNING / "stage-rc9-exynos-telephony.py"))
    prior = runpy.run_path(str(HERE / "package-rc9-default-call-completion.py"))
    common = runpy.run_path(str(HERE / "package-rc9-launcher-unirender.py"))
    image_bytes, core_bytes = stage["IMAGE_BYTES"], stage["CORE_BYTES"]
    jar_path, sidecar_path = patch["JAR"], patch["VERITY"]
    receipt = json.loads((staged / "system-receipt.json").read_bytes())
    dex = json.loads((staged / "qperformance-dex-receipt.json").read_bytes())

    source_fields = {
        "model": "SM-G998B", "source_sha256": patch["SOURCE_SYSTEM"], "image_bytes": image_bytes,
        "jar_sha256": patch["SOURCE_TELEPHONY"], "telephony_files_preserved": True,
        "all_filesystem_metadata_verified": True, "erofs_check_passed": True,
        "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
        "only_changed_files": [str(jar_path), str(sidecar_path)],
    }
    dex_fields = {
        "source_qperformance_sha256": patch["SOURCE_JAR"],
        "source_qperformance_fsverity_sha256": patch["SOURCE_VERITY"],
        "source_fsverity_matches_current_jar": False,
        "changed_class": str(patch["PERFORMANCE"]), "changed_method": patch["METHOD"],
        "dex_roundtrip_verified": True,
    }
    if any(receipt.get(name) != value for name, value in source_fields.items()) or any(
            dex.get(name) != value for name, value in dex_fields.items()):
        raise ValueError("The verified System and scoped QPerformance DEX receipts are required")
    hint_method = dex.get("additional_guarded_hint_method")
    if hint_method not in (None, patch["HINT_METHOD"]):
        raise ValueError("Unexpected additional performance hint guard")
    label = "qperformance-jni-fallback" if hint_method else "qperformance-prop-fallback"

    system_target = receipt["system_sha256"]
    jar_target = dex["patched_qperformance_sha256"]
    verity_target = dex["patched_qperformance_fsverity_sha256"]
    if not all(re.fullmatch(r"[a-f0-9]{64}", digest) for digest in (system_target, jar_target, verity_target)):
        raise ValueError("Unexpected candidate digests")
    if (system_target == patch["SOURCE_SYSTEM"] or jar_target == patch["SOURCE_JAR"]
            or verity_target == patch["SOURCE_VERITY"]):
        raise ValueError("Expected the changed System, JAR, and sidecar digests")

    candidate = staged / "system.img"
    dump = stage["TOOLS"] / "dump.erofs"
    for image, expected_jar, expected_sidecar in (
            (source, patch["SOURCE_JAR"], patch["SOURCE_VERITY"]),
            (candidate, jar_target, verity_target)):
        content = subprocess.check_output([dump, "--cat", f"--path=/{jar_path}", image])
        sidecar = subprocess.check_output([dump, "--cat", f"--path=/{sidecar_path}", image])
        if (sha256(content).hexdigest() != expected_jar or sha256(sidecar).hexdigest() != expected_sidecar
                or (image == candidate and sidecar != stage["verity_metadata"](content))):
            raise ValueError(f"Unverified QPerformance JAR or sidecar in {image}")

    def validate_delta(ranges, _positions, block):
        if not any(start * block < core_bytes for start, _ in ranges) or not any(
                end * block > core_bytes for _, end in ranges):
            raise ValueError("Expected both EROFS and integrity-tree changes")

    companions = {"system_ext": prior["SYSTEM_EXT"], "odm": prior["ODM"], "vendor": VENDOR}

    def recovery_guard(before, after):
        return prior["guard"](before, after, image_bytes, companions).replace(
            b"RC9 call completion", b"RC9 QPerformance fallback")

    common["build_pair"](
        updater, source, candidate, output, partition="system", label=label, mount_pattern=prior["MOUNTS"],
        expected_hashes=(patch["SOURCE_SYSTEM"], system_target), image_bytes=image_bytes,
        validate_delta=validate_delta, guard_factory=recovery_guard, companion_hashes=companions,
        include_preflight=True, reproducible=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("updater", "source", "staged", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    build(**vars(parser.parse_args()))
