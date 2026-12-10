#!/usr/bin/env python3
"""Re-sign the verified cold DSDS transfer for the RC9 call repair System."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZIP_STORED, ZipFile


HERE = Path(__file__).resolve().parent
BUILDER = runpy.run_path(str(HERE / "build-rc9-cold-dsds-vendor.py"))
PACKAGE = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
SUPPORT = runpy.run_path(str(HERE / "build-boot-diagnostic-package.py"))
SIGNING = runpy.run_path(str(HERE / "ota-sign.py"))
SYSTEM = BUILDER["COMPANIONS"]["system"]
CALL_REPAIR_SYSTEM = "5be4b431cd313fad783493252bc39e974eca6e5d5d284fd3ed6b53b97903bc18"
LABEL = "cold-dsds-vendor-r2"
HELPER = f"p3s-rc9-{LABEL}-check.sh"


def repack(source, output):
    if not source.is_dir() or not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Expected an existing R2 package directory and a new output directory")
    evidence = json.loads((source / "vendor-receipt.json").read_text())
    baseline, target = evidence["source_vendor_sha256"], evidence["vendor_sha256"]
    if (baseline != BUILDER["SOURCE"] or evidence["persistent_ready_dsds"] is not True
            or evidence["standalone_avb_verified"] is not True
            or evidence["required_companion_sha256"] != BUILDER["COMPANIONS"]
            or evidence["required_physical_sha256"] != BUILDER["PHYSICAL"]):
        raise ValueError("The source is not the verified persistent-ready DSDS build")

    cert, key = (HERE.parent / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    cert_sha = sha256(SIGNING["cert_der"](cert)).hexdigest()
    if cert_sha != SUPPORT["OWNER_CERT_SHA"]:
        raise ValueError("Unexpected owner certificate")

    with tempfile.TemporaryDirectory(prefix="rc9-dsds-repack-", dir=output.parent) as folder:
        scratch = Path(folder)
        staged = scratch / "verified"
        staged.mkdir()
        for action, (before, after) in {
                "preflight": (baseline, baseline), "install": (baseline, target),
                "rollback": (target, baseline)}.items():
            name = f"SM-G998B-RC9-{LABEL}-{action}-owner-signed.zip"
            old_path = source / name
            receipt = json.loads((source / (name + ".receipt.json")).read_text())
            writing = action != "preflight"
            if (receipt["source_vendor_sha256"] != before or receipt["target_vendor_sha256"] != after
                    or receipt["required_system_sha256"] != SYSTEM
                    or receipt["required_system_ext_sha256"] != BUILDER["COMPANIONS"]["system_ext"]
                    or receipt["required_odm_sha256"] != BUILDER["COMPANIONS"]["odm"]
                    or receipt["owner_certificate_sha256"] != cert_sha or receipt["owner_cms_verified"] is not True
                    or receipt["only_write"] != ("vendor" if writing else None)
                    or receipt["exact_sparse_apply_verified"] is not writing or (receipt["blocks"] > 0) != writing):
                raise ValueError(f"Unexpected original {action} receipt")

            expected = {SUPPORT["UPDATER"], SUPPORT["EDIFY"], SUPPORT["CERTIFICATE"], HELPER}
            if writing:
                expected |= {"vendor.transfer.list", "vendor.patch.dat", "vendor.new.dat.br"}
            with ZipFile(old_path) as archive:
                if len(archive.namelist()) != len(expected) or set(archive.namelist()) != expected:
                    raise ValueError(f"Unexpected original {action} package members")
                covered = old_path.stat().st_size - len(archive.comment) - 2
                members = {member: archive.read(member) for member in archive.namelist()}
            signer = {"signed_bytes": covered,
                      "signed_prefix_sha256": SIGNING["sha256_prefix"](old_path, covered).hex()}
            old_hash = SUPPORT["verify_cms"](old_path, cert, signer, scratch)
            if (receipt["archive_sha256"] != old_hash or receipt["bytes"] != old_path.stat().st_size
                    or members[HELPER] != BUILDER["recovery_guard"](before, after)
                    or members[SUPPORT["EDIFY"]] != PACKAGE["installer"](
                        action, "vendor", LABEL, tuple(BUILDER["COMPANIONS"]))
                    or sha256(members[SUPPORT["UPDATER"]]).hexdigest() != SUPPORT["UPDATER_SHA"]):
                raise ValueError(f"Unexpected original {action} contents or owner signature")

            old_guard = f'check_hash "$3" {SYSTEM} system'.encode()
            new_guard = f'check_hash "$3" {CALL_REPAIR_SYSTEM} system'.encode()
            if members[HELPER].count(old_guard) != 1:
                raise ValueError("Expected one exact System guard")
            members[HELPER] = members[HELPER].replace(old_guard, new_guard, 1)
            subprocess.run(["sh", "-n"], input=members[HELPER], check=True)
            new_path = staged / name
            with ZipFile(new_path, "x", compression=ZIP_STORED) as archive:
                for member, content in members.items():
                    archive.writestr(PACKAGE["fixed_entry"](member), content)
            signed = SIGNING["sign_zip"](new_path, key, cert)
            new_hash = SUPPORT["verify_cms"](new_path, cert, signed, scratch)
            with ZipFile(old_path) as old, ZipFile(new_path) as new:
                if (set(new.namelist()) != expected or new.read(HELPER) != members[HELPER]
                        or any(new.read(member) != old.read(member) for member in expected - {HELPER})):
                    raise ValueError(f"Transfer or non-System guard content changed in {action}")
            receipt.update(archive_sha256=new_hash, bytes=new_path.stat().st_size,
                           required_system_sha256=CALL_REPAIR_SYSTEM, verified_original_r2_archive_sha256=old_hash,
                           only_system_companion_guard_changed=True)
            (staged / (name + ".receipt.json")).write_text(json.dumps(receipt, indent=2) + "\n")
            print(name, receipt["blocks"], new_hash, flush=True)

        evidence["required_companion_sha256"]["system"] = CALL_REPAIR_SYSTEM
        evidence["only_system_companion_guard_changed"] = True
        (staged / "vendor-receipt.json").write_text(json.dumps(evidence, indent=2) + "\n")
        staged.rename(output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", required=True, type=Path)
    cli.add_argument("--output", required=True, type=Path)
    repack(**vars(cli.parse_args()))
