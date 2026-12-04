#!/usr/bin/env python3
"""Consolidate the handset-verified RC9 revisions into the owner TWRP installer."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess


HERE = Path(__file__).resolve().parent
NAME = "SM-G998B-Monster-ColorOS-17-RC9-consolidated-owner-signed.zip"
CHECKPOINT_SHA = "4388585aa620f93b41c4f464b3c3a7b48bb99b07c1fe38fdc2c2631815f06593"
IMAGES = {
    "system": "ac624e5278e1ed9b8bd8595d8c754c6216cb18669b7f3567aaa7fb9fccfb7986",
    "system_ext": "51bf3c3b7699f3161e89effe437415242cd64f69843134cf0b775d1b81141b6e",
    "vendor": "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545",
    "odm": "ad2bdb923ce59b5c2876508bc68af90c850d4b343ac90e2c86f77c9bc9393e55",
    "my_product": "0380fc539887759146cd08b9c761c9dc75f60f4334c885e4186a7bc20102319b",
}
SYSTEM_BYTES = 807_600_128
TELEPHONY_JAR = "/system/framework/telephony-common.jar"
TELEPHONY_SHA = "a97fc736e22c99be82fbfb454613ebbf6bf2e8343c8b0107a16db41d5d50143c"
REPAIRED_TELEPHONY_SHA = "55c3923577a69f2e17395059008d3d8f3e279372cbaeaba3ca91baddce90b303"
DUMP_EROFS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/dump.erofs")


def verify_touch_candidate(system, receipt_path, telephony_receipt):
    receipt = json.loads(receipt_path.read_bytes())
    expected = {"model": "SM-G998B", "image_bytes": SYSTEM_BYTES, "source_sha256": IMAGES["system"],
                "erofs_check_passed": True, "standalone_hashtree_verified": True,
                "enforcing_policy_changed": False, "touch_fix_verified": True}
    if any(receipt.get(field) != value for field, value in expected.items()):
        raise ValueError("Expected the verified persistent-touch staging receipt for the handset baseline")
    target = receipt.get("system_sha256", "")
    if not isinstance(target, str) or not re.fullmatch(r"[0-9a-f]{64}", target) or target == IMAGES["system"]:
        raise ValueError("The touch receipt must identify a new, exact System image")
    expected_telephony = TELEPHONY_SHA
    voice_status = {}
    if telephony_receipt is not None:
        handset = json.loads(telephony_receipt.read_bytes())
        live_evidence = {"model": "SM-G998B", "system_sha256": target, "boot_completed": True,
                         "selinux": "Enforcing", "incoming_call_presentation_verified": True,
                         "pstn_notifier_registered": True,
                         "telephony_jar_sha256": REPAIRED_TELEPHONY_SHA}
        if any(handset.get(field) != value for field, value in live_evidence.items()):
            raise ValueError("The corrected JAR requires a verified incoming ring on this exact enforcing System")
        answered, audio = (handset.get(field) for field in ("incoming_call_answered", "audio_verified"))
        if type(answered) is not bool or type(audio) is not bool or (audio and not answered):
            raise ValueError("Record the actual answer and audio verification status")
        voice_status = {"incoming_call_presentation_verified": True, "pstn_notifier_registered": True,
                        "incoming_call_answered": answered, "audio_verified": audio}
        expected_telephony = REPAIRED_TELEPHONY_SHA
    telephony = subprocess.check_output([DUMP_EROFS, "--cat", f"--path={TELEPHONY_JAR}", system])
    if sha256(telephony).hexdigest() != expected_telephony:
        raise ValueError("The touch System does not carry the required telephony JAR")
    return target, expected_telephony, voice_status


def build(args):
    reinstall = runpy.run_path(str(HERE / "build-rc9-reinstall.py"))
    hashes = IMAGES.copy()
    telephony = TELEPHONY_SHA
    voice_status = {}
    if args.telephony_receipt is not None and args.touch_receipt is None:
        raise ValueError("The repaired telephony JAR requires the matching combined System staging receipt")
    if args.touch_receipt is not None:
        hashes["system"], telephony, voice_status = verify_touch_candidate(
            args.system, args.touch_receipt, args.telephony_receipt)
    odm = json.loads(args.odm.with_name("odm-receipt.json").read_bytes())
    if odm.get("image_sha256") != hashes["odm"] or odm.get("enforcing_gate_passed") is not True:
        raise ValueError("Expected the final handset ODM with its enforcing-policy validation receipt")
    fields = {"odm_policy_sha256": odm["policy_sha256"],
              "release_variant": "consolidated",
              "persistent_touch_fix_included": args.touch_receipt is not None,
              "baseline_telephony_jar_sha256": TELEPHONY_SHA,
              "telephony_jar_sha256": telephony,
              "incoming_call_presentation_fix_included": args.telephony_receipt is not None,
              "super_logical_metadata_recreated": True,
              "handset_baseline_partitions_sha256": IMAGES,
              **voice_status}
    precompressed = {}
    if args.payload_cache:
        for partition, digest in hashes.items():
            path = args.payload_cache / f"{partition}-{digest}.new.dat.br"
            if path.is_file():
                precompressed[partition] = path
    reinstall["build_from_template"](
        args, name=NAME, source_sha=CHECKPOINT_SHA, image_hashes=hashes, receipt_fields=fields,
        source_scope="monster-c2-twrp-coloros-rc9-checkpoint",
        source_completion=b"P3S_MONSTER_COLOROS_RC9_CHECKPOINT_COMPLETE",
        scope="monster-c2-twrp-coloros-rc9-checkpoint",
        completion=b"P3S_MONSTER_COLOROS_RC9_CONSOLIDATED_COMPLETE",
        precompressed=precompressed,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "system", "system-ext", "vendor", "odm", "my-product", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--touch-receipt", type=Path, help="Receipt for a verified persistent-touch System replacement")
    parser.add_argument("--telephony-receipt", type=Path, help="Handset incoming-call proof for the exact combined System")
    parser.add_argument("--payload-cache", type=Path, help="Directory with optional partition-hash.new.dat.br inputs")
    build(parser.parse_args())
