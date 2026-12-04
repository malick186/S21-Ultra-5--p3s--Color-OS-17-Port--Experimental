#!/usr/bin/env python3
"""Fold the handset-verified Side-button repair into the full RC9 installer."""

import argparse
import json
from pathlib import Path
import runpy
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
NAME = "SM-G998B-Monster-ColorOS-17-RC9-consolidated-r2-owner-signed.zip"
SCOPE = "monster-c2-twrp-coloros-rc9-checkpoint"
COMPLETION = b"P3S_MONSTER_COLOROS_RC9_CONSOLIDATED_COMPLETE"
BASELINE = "c9c8769b1688a0773e61dbdc8e57d52f28bbf64bfca574b4bec5f55b9bcd5344"
SYSTEM_EXT_BEFORE = "51bf3c3b7699f3161e89effe437415242cd64f69843134cf0b775d1b81141b6e"
SYSTEM_EXT_AFTER = "223677685a4e124330f168b5898243e2c3d0cb18843ab02960d91e8330671837"
SIDE_KEY_ZIP = "SM-G998B-RC9-side-key-latency-install-owner-signed.zip"
SIDE_KEY_HASH = "3f2603fd62a29a4c1d9fb80c1dd94dc4fcafcd37eaec41a71e0d0f7b52c3a46f"
INHERITED_EVIDENCE = (
    "odm_policy_sha256",
    "persistent_touch_fix_included",
    "baseline_telephony_jar_sha256",
    "telephony_jar_sha256",
    "incoming_call_presentation_fix_included",
    "super_logical_metadata_recreated",
    "handset_baseline_partitions_sha256",
    "incoming_call_presentation_verified",
    "pstn_notifier_registered",
    "incoming_call_answered",
    "audio_verified",
    "handset_user_confirmed_answer_and_two_way_audio",
    "answer_and_audio_evidence",
    "mobile_data_verified_on_corrected_system",
    "lte_registered_during_final_test",
    "radio_handset_test",
)


def require_fields(receipt, expected, description):
    mismatched = [key for key, value in expected.items() if receipt.get(key) != value]
    if mismatched:
        raise ValueError(f"{description} differs in {', '.join(mismatched)}")


def build(args):
    release = runpy.run_path(str(HERE / "build-rc9-reinstall.py"))
    baseline = json.loads(args.source.with_suffix(".zip.receipt.json").read_bytes())
    require_fields(baseline, {
        "archive_sha256": BASELINE, "model": "SM-G998B", "scope": SCOPE,
        "installer_revision": 11, "enforcing_gate_passed": True,
        "userdata_written": False, "metadata_written": False,
        "persistent_touch_fix_included": True, "incoming_call_answered": True,
        "audio_verified": True,
    }, "Recorded consolidated RC9 baseline")
    with ZipFile(args.source) as archive:
        manifest = json.loads(archive.read(release["MANIFEST"]))
    partitions = manifest["partitions"]
    if partitions != baseline["partitions"]:
        raise ValueError("The source receipt does not match the archive's partition manifest")
    require_fields(partitions["system_ext"], {
        "bytes": 966_709_248, "sha256": SYSTEM_EXT_BEFORE,
    }, "Consolidated System Ext preimage")

    stage = json.loads(args.system_ext.with_name("system_ext-receipt.json").read_bytes())
    require_fields(stage, {
        "model": "SM-G998B", "image_bytes": partitions["system_ext"]["bytes"],
        "source_sha256": SYSTEM_EXT_BEFORE, "system_ext_sha256": SYSTEM_EXT_AFTER,
        "changed_library": "/lib64/lib_inputflingerEx.so", "library_bytes_changed": 1,
        "old_lookup": "AServiceManager_getService", "new_lookup": "AServiceManager_checkService",
        "erofs_metadata_identical": True, "erofs_check_passed": True,
        "standalone_hashtree_verified": True, "enforcing_policy_changed": False,
    }, "Side-button System Ext staging receipt")

    update = args.system_ext.with_name(SIDE_KEY_ZIP)
    if release["digest_file"](update) != SIDE_KEY_HASH:
        raise ValueError("The Side-button update differs from the ZIP tested on the handset")
    handset = json.loads(update.with_suffix(".zip.receipt.json").read_bytes())
    require_fields(handset, {
        "archive_sha256": SIDE_KEY_HASH, "only_write": "system_ext",
        "source_system_ext_sha256": SYSTEM_EXT_BEFORE, "target_system_ext_sha256": SYSTEM_EXT_AFTER,
        "required_system_sha256": partitions["system"]["sha256"],
        "required_odm_sha256": partitions["odm"]["sha256"],
        "required_vendor_sha256": partitions["vendor"]["sha256"],
        "owner_certificate_sha256": baseline["owner_certificate_sha256_der"],
        "owner_cms_verified": True, "handset_execution_verified": True,
        "handset_selinux": "Enforcing", "handset_lock_wake_unlock_confirmed": True,
    }, "Side-button handset proof")

    evidence = {name: baseline[name] for name in INHERITED_EVIDENCE}
    evidence.update(
        release_variant="consolidated-r2",
        side_key_latency_fix_included=True,
        side_key_handset_verified=True,
        side_key_handset_selinux=handset["handset_selinux"],
        side_key_tested_update_sha256=SIDE_KEY_HASH,
        side_key_timing_before_ms=handset["handset_timing_before_ms"],
        side_key_timing_after_ms=handset["handset_timing_after_ms"],
    )
    release["build_from_template"](
        args, name=NAME, source_sha=BASELINE, image_hashes={"system_ext": SYSTEM_EXT_AFTER},
        receipt_fields=evidence, source_scope=SCOPE, scope=SCOPE,
        source_completion=COMPLETION, completion=COMPLETION,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--system-ext", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    build(parser.parse_args())
