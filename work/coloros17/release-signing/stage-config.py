#!/usr/bin/env python3
"""Prepare the exact unsigned p3s owner-signing input configuration."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import tarfile
import tempfile


def build(project, avbtool):
    release = project / "release-signing"
    trial = project / "policy-release"
    artifacts = trial / "fixtures"
    trust = json.loads((release / "trust-evidence.json").read_text())
    paired_path = release / "dtbo.kernel-paired.unsigned"
    pairing_receipt = release / "dtbo.kernel-paired.receipt.json"
    paired = json.loads(pairing_receipt.read_text())
    if hashlib.sha256(paired_path.read_bytes()).hexdigest() != paired["candidate_dtbo_unsigned_sha256"]:
        raise ValueError("The paired DTBO source differs from its readback")

    boot_paths = {name: str(trial / "boot-fixtures" / f"{name}.host-fixture")
                  for name in ("boot", "vendor_boot")}
    if hashlib.sha256(Path(boot_paths["boot"]).read_bytes()).hexdigest() != paired["paired_boot_sha256"]:
        raise ValueError("The intended boot has changed since the DTBO pairing test")
    mutable_paths = {
        "system": str(artifacts / "system.host-fixture.erofs"),
        "system_ext": str(artifacts / "system_ext.host-fixture.erofs"),
        "vendor": str(artifacts / "vendor.policy-fixture.img"),
        "odm": str(artifacts / "odm.policy-fixture.img"),
    }
    if not all(Path(path).is_file() for path in (*boot_paths.values(), *mutable_paths.values())):
        raise ValueError("A real V4 integration input is unavailable")
    reader = runpy.run_path(str(release / "inspect-trust.py"))
    module = runpy.run_path(str(avbtool))
    stock_ap, = (project / "firmware" / "stock" / "verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    with tempfile.TemporaryDirectory(prefix="p3s-stock-dtbo-probe-") as directory:
        probe = Path(directory) / "exact-c2-dtbo.img"
        with tarfile.open(stock_ap, mode="r:") as stock:
            with stock.extractfile("dtbo.img.lz4") as entry:
                probe.write_bytes(reader["tool"]("lz4", "-dc", input_data=entry.read()))
        dtbo = reader["summarize_vbmeta"](module, probe)
    original = trust["stock_c2"]["vbmeta"]
    stock_chain, = (row for row in original["descriptors"] if row["partition"] == "dtbo")
    if dtbo["embedded_public_key_sha256"] != stock_chain["child_public_key_sha256"]:
        raise ValueError("The original C2 DTBO does not match the original authenticated top")
    if not dtbo["signature_verified_using_embedded_key"]:
        raise ValueError("The exact stock DTBO metadata signature did not verify")
    if any(row["partition"] == "vbmeta_system" for row in original["descriptors"]):
        raise ValueError("Unexpected pre-existing logical child slot in stock vbmeta")
    return {
        "scope": "Unsigned host staging configuration. No independently trusted owner signing identity established.",
        "mutable_partitions": mutable_paths,
        "boot": boot_paths,
        "dtbo": {"mode": "matched-owner", "path": str(paired_path),
                 "pairing_receipt": str(pairing_receipt)},
        "vbmeta_system_rollback_location": 2,
        "rollback_indices": {"vbmeta": original["rollback_index"],
                             "vbmeta_system": trust["stock_c2"]["vbmeta_system"]["rollback_index"],
                             "dtbo": dtbo["rollback_index"]},
        "rollback_location_evidence": {
            "stock_dtbo_slot": stock_chain["rollback_index_location"],
            "stock_recovery_slot": 6, "stock_prism_slot": 12, "stock_optics_slot": 13,
            "new_system_slot": "Host lab slot 2, since the original C2 top has no vbmeta_system chain. "
                               "The actual target rollback location and counter require validation.",
        },
        "owner_signing_ready": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("avbtool", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = build(args.project.resolve(), args.avbtool.resolve())
    args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
