#!/usr/bin/env python3
"""Derive the signed RC9 test installer from the verified MonsterROM RC8 release."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
RC8_SHA = "6bf61d606ba613d1576a03b0158f1fdff3562cdad4532393890ae057696f90db"
SCOPE = "monster-c2-twrp-coloros-rc9-test"
NAME = "SM-G998B-Monster-ColorOS-17-RC9-test-owner-signed.zip"
PREFLIGHT = "p3s-monster-coloros-rc9-owner-signed-preflight.zip"
MANIFEST = "p3s-image-manifest.json"
SCRIPT = "META-INF/com/google/android/updater-script"


def digest(data):
    return sha256(data).hexdigest()


def runtime_evidence(path, odm_hash):
    log = path.read_bytes().decode(errors="replace")
    pid, = re.findall(r"^RC7_FIXTURE_OVERLAYS observer_pid=([0-9]+)\r?$", log, re.M)
    if (odm_hash not in log or "QEMU_EXIT=124" not in log or "permissive=0" not in log
            or "RC7_FIXTURE_EXEC shipped init selinux_setup enforcing=1" not in log
            or not re.search(rf"Untracked process \(pid: {pid} .*exited with status 0\b", log)
            or "starting service 'lmkd'" not in log or "starting service 'tz_service'" not in log
            or re.search(r"Service 'lmkd'.*(exited|SIGABRT)", log)
            or re.search(r'avc:.*denied.*comm="(tzdaemon|tzts_daemon)".*vendor_teegris_prop', log)):
        raise ValueError("Expected the exact enforcing RC9 guest with TrustZone reached and no targeted denial")
    return {"guest_log_sha256": digest(path.read_bytes()),
            "guest_trustzone_service_status_1_count": len(re.findall(r"Service 'tz_service'.*exited with status 1", log)),
            "guest_targeted_denial_absent": True, "handset_boot_verified": False}


def installer(archive, receipt, partition):
    before = json.loads(archive.read(MANIFEST))
    if (before != {"scope": "monster-c2-twrp-coloros-rc8-test", "partitions": receipt["partitions"]}
            or before["partitions"]["odm"] != {"bytes": partition["image_bytes"], "sha256": partition["source_odm_sha256"]}):
        raise ValueError("The source manifest or ODM geometry differs from RC8")
    script = archive.read(SCRIPT)
    original_hash = partition["source_odm_sha256"].encode()
    marker = b"P3S_MONSTER_COLOROS_RC8_INSTALL_COMPLETE"
    if script.count(original_hash) != 1 or script.count(marker) != 1 or b"format(" in script:
        raise ValueError("Expected the exact RC8 ODM readback and completion marker")
    partitions = {**before["partitions"], "odm": {"bytes": partition["image_bytes"], "sha256": partition["image_sha256"]}}
    return partitions, {MANIFEST: (json.dumps({"scope": SCOPE, "partitions": partitions}, indent=2) + "\n").encode(),
                        SCRIPT: script.replace(original_hash, partition["image_sha256"].encode())
                        .replace(marker, b"P3S_MONSTER_COLOROS_RC9_INSTALL_COMPLETE")}


def build(args):
    rc6 = runpy.run_path(str(HERE / "stage-rc6-release.py"))
    support = rc6["R4"]
    cert, key = (PROJECT / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    if digest(support["SIGN"]["cert_der"](cert)) != support["CERT_SHA"]:
        raise ValueError("Expected the certificate already trusted by owner TWRP")
    names = (NAME, NAME + ".receipt.json", PREFLIGHT, PREFLIGHT + ".receipt.json")
    if any((args.output / name).exists() for name in names):
        raise ValueError("Use unused RC9 output names")
    partition = json.loads((args.images / "odm-receipt.json").read_bytes())
    if partition["enforcing_gate_passed"] is not True:
        raise ValueError("The candidate ODM must pass the enforcing policy gate")
    delivery = {"partitions": {"odm": {**partition, "image_path": args.images / "odm.img",
                                       "data_path": args.images / "odm.new.dat.br"}}}
    receipt = json.loads(args.source.with_suffix(".zip.receipt.json").read_bytes())
    with ZipFile(args.source) as source, tempfile.TemporaryDirectory(prefix="rc9-owner-", dir=args.output) as directory:
        stage = Path(directory)
        target, proof, smoke, smoke_proof = (stage / name for name in names)
        partitions, replacements = installer(source, receipt, partition)
        layout, ranges, zip64 = rc6["stored_layout"](source)
        before = rc6["StoredDigests"](ranges)
        print("Verifying the pinned RC8 signature and every source member", flush=True)
        baseline = support["VERIFY"](args.source, cert, signed_chunk_observer=before.observe)
        if baseline["archive_sha256"] != RC8_SHA:
            raise ValueError("Expected the exact verified RC8 package")
        original = before.finish(receipt["signer"]["signed_bytes"])
        print("Staging all RC8 payloads with the corrected RC9 ODM", flush=True)
        rc6["rebuild"](source, target, zip64, replacements, delivery)
        with ZipFile(target) as candidate:
            after_layout, after_ranges, after_zip64 = rc6["stored_layout"](candidate)
            if list(layout) != list(after_layout) or layout != after_layout or zip64 != after_zip64:
                raise ValueError("RC9 changed the validated RC8 ZIP layout")
            rc6["read_back_delivery"](candidate, delivery)
        evidence = runtime_evidence(args.guest_log, partition["image_sha256"])
        print("Owner-signing RC9 and independently verifying the delivered bytes", flush=True)
        signer = support["SIGN"]["sign_zip"](target, key, cert)
        record = {"model": "SM-G998B", "scope": SCOPE, "partitions": partitions, "signer": signer,
                  "recovery_installer_included": True, "installer_revision": 10, "vbmeta_flags": 2,
                  "source_archive_sha256": RC8_SHA, "odm_policy_sha256": partition["policy_sha256"], **evidence}
        proof.write_text(json.dumps(record, indent=2) + "\n")
        observer = rc6["StoredDigests"](after_ranges)
        verified = support["VERIFY"](target, cert, signed_chunk_observer=observer.observe)
        expected = {**original, **{name: digest(data) for name, data in replacements.items()},
                    "odm.new.dat.br": partition["data_sha256"]}
        if observer.finish(signer["signed_bytes"]) != expected:
            raise ValueError("RC9 changed a member outside the approved deliverables")
        runpy.run_path(str(HERE / "Prepare-ROMPreflightZip.py"))["build"](target, smoke, key, cert)
        preflight = json.loads(smoke_proof.read_bytes())
        proof.write_text(json.dumps({**record, **verified, "preflight_sha256": preflight["archive_sha256"],
                                     "verified_changed_members": sorted((*replacements, "odm.new.dat.br"))}, indent=2) + "\n")
        rc6["publish"]([(path, args.output / path.name) for path in (proof, smoke_proof, smoke, target)])
        print(f"{verified['archive_sha256']}  {args.output / NAME}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "images", "guest-log", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    build(parser.parse_args())
