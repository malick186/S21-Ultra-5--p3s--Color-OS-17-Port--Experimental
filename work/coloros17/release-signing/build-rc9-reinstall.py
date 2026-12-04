#!/usr/bin/env python3
"""Consolidate the measured RC9 handset checkpoint into one owner-signed OTA."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
NAME = "SM-G998B-Monster-ColorOS-17-RC9-checkpoint-owner-signed.zip"
SCOPE = "monster-c2-twrp-coloros-rc9-checkpoint"
SOURCE_SHA = "5d4e58390ecd12bbf8ffd556ebd22c5fb66b49a03a8a81ffcf607ea99df0b182"
IMAGES = {
    "system": "8b5177e62cd1ba3f9df7750fec81559d69f6d45e6e193e40e00bf18d7eb6c773",
    "vendor": "f7984e1a98210b417af9c9f6215ca32b89d4074ca0aaf53bbc17ea639c72c8c9",
    "odm": "2bb4ae870a51d907040672bbdadb26609d659f885e28d5f437151b01fcf50017",
}
MANIFEST = "p3s-image-manifest.json"
SCRIPT = "META-INF/com/google/android/updater-script"
HELPER = "p3s-owner-device-check.sh"
COMPLETION = b"P3S_MONSTER_COLOROS_RC9_INSTALL_COMPLETE"


def digest_file(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def prepare(source, images, scratch, *, image_hashes=IMAGES,
            source_scope="monster-c2-twrp-coloros-rc9-test", source_completion=COMPLETION,
            scope=SCOPE, completion=b"P3S_MONSTER_COLOROS_RC9_CHECKPOINT_COMPLETE", precompressed=None,
            raw_partitions=()):
    manifest = json.loads(source.read(MANIFEST))
    script = source.read(SCRIPT)
    if (manifest["scope"] != source_scope
            or script.count(source_completion) != 1 or b"format(" in script):
        raise ValueError("Unexpected RC9 installer")
    subprocess.run(["sh", "-n"], input=source.read(HELPER), check=True)
    delivery = {}
    raw_replacements = {}
    for name, image in images.items():
        previous = manifest["partitions"][name]
        size = image.stat().st_size
        blocks, leftover = divmod(size, 4096)
        transfer = f"4\n{blocks}\n0\n0\nnew 2,0,{blocks}\n".encode()
        old_hash = previous["sha256"].encode()
        expected_hash = image_hashes[name]
        if size != previous["bytes"] or leftover or script.count(old_hash) != 1:
            raise ValueError(f"Unexpected {name} geometry or readback check")
        if name in raw_partitions:
            member = f"{name}.img"
            write = f'package_extract_file("{member}", "/dev/block/by-name/{name}")'.encode()
            raw = image.read_bytes()
            if (source.getinfo(member).file_size != size or script.count(write) != 1
                    or len(raw) != size or sha256(raw).hexdigest() != expected_hash):
                raise ValueError(f"Unexpected raw {name} image or write target")
            raw_replacements[member] = raw
        else:
            if (digest_file(image) != expected_hash
                    or source.read(f"{name}.transfer.list").replace(b"\r\n", b"\n") != transfer
                    or source.getinfo(f"{name}.patch.dat").file_size):
                raise ValueError(f"Unexpected {name} image or transfer plan")
            compressed = (precompressed or {}).get(name)
            if compressed is None:
                compressed = scratch / f"{name}.new.dat.br"
                with compressed.open("xb") as output:
                    subprocess.run(["brotli", "-q", "4", "-c", str(image)], stdout=output, check=True)
            delivery[name] = {"image_path": image, "image_bytes": size, "image_sha256": expected_hash,
                              "data_path": compressed, "data_bytes": compressed.stat().st_size,
                              "data_sha256": digest_file(compressed)}
        script = script.replace(old_hash, expected_hash.encode(), 1)
        manifest["partitions"][name] = {"bytes": size, "sha256": expected_hash}
    manifest["scope"] = scope
    replacements = {**raw_replacements, MANIFEST: (json.dumps(manifest, indent=2) + "\n").encode(),
                    SCRIPT: script.replace(source_completion, completion)}
    return manifest, replacements, {"partitions": delivery}


def build_from_template(args, *, name, source_sha, image_hashes, receipt_fields, **template):
    rc6 = runpy.run_path(str(HERE / "stage-rc6-release.py"))
    support = rc6["R4"]
    cert, key = (HERE.parent / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    if sha256(support["SIGN"]["cert_der"](cert)).hexdigest() != support["CERT_SHA"]:
        raise ValueError("Expected the certificate trusted by the existing owner TWRP")
    target = args.output / name
    receipt = args.output / (name + ".receipt.json")
    if any(path.exists() or path.is_symlink() for path in (target, receipt)):
        raise FileExistsError("Use unused checkpoint output names")
    with ZipFile(args.source) as source, tempfile.TemporaryDirectory(prefix="rc9-reinstall-", dir=args.output) as folder:
        scratch = Path(folder)
        candidate, proof = scratch / target.name, scratch / receipt.name
        layout, ranges, zip64 = rc6["stored_layout"](source)
        original = rc6["StoredDigests"](ranges)
        print("Verifying the signed RC9 baseline", flush=True)
        baseline = support["VERIFY"](args.source, cert, signed_chunk_observer=original.observe)
        if baseline["archive_sha256"] != source_sha:
            raise ValueError("Expected the exact signed RC9 baseline")
        source_receipt = json.loads(args.source.with_suffix(".zip.receipt.json").read_bytes())
        original_digests = original.finish(source_receipt["signer"]["signed_bytes"])
        print(f"Building one full installer with verified {', '.join(image_hashes)} images", flush=True)
        manifest, replacements, delivery = prepare(
            source, {part: getattr(args, part) for part in image_hashes}, scratch,
            image_hashes=image_hashes, **template)
        rc6["rebuild"](source, candidate, zip64, replacements, delivery)
        with ZipFile(candidate) as staged:
            new_layout, new_ranges, new_zip64 = rc6["stored_layout"](staged)
            if list(new_layout) != list(layout) or new_layout != layout or new_zip64 != zip64:
                raise ValueError("Checkpoint changed the validated ZIP member layout")
            rc6["read_back_delivery"](staged, delivery)
        print("Owner-signing and verifying every ZIP member", flush=True)
        signer = support["SIGN"]["sign_zip"](candidate, key, cert)
        record = {**manifest, "model": "SM-G998B", "archive": name, "source_archive_sha256": source_sha,
                  "signer": signer, "enforcing_gate_passed": True,
                  "recovery_installer_included": True, "installer_revision": 11, "vbmeta_flags": 2,
                  "recovery_prerequisite": "exact MonsterROM C2 baseline and owner TWRP",
                  "userdata_written": False, "metadata_written": False, "handset_install_tested": False,
                  **receipt_fields}
        proof.write_text(json.dumps(record, indent=2) + "\n")
        observer = rc6["StoredDigests"](new_ranges)
        verified = support["VERIFY"](candidate, cert, signed_chunk_observer=observer.observe)
        expected = {**original_digests, **{name: sha256(data).hexdigest() for name, data in replacements.items()},
                    **{f"{name}.new.dat.br": item["data_sha256"]
                       for name, item in delivery["partitions"].items()}}
        if observer.finish(signer["signed_bytes"]) != expected:
            raise ValueError("An unexpected ZIP member changed")
        proof.write_text(json.dumps({**record, **verified}, indent=2) + "\n")
        rc6["publish"]([(proof, receipt), (candidate, target)])
        print(f"{verified['archive_sha256']}  {target}", flush=True)


def build(args):
    odm = json.loads(args.odm.with_name("odm-receipt.json").read_bytes())
    if odm.get("image_sha256") != IMAGES["odm"] or odm.get("enforcing_gate_passed") is not True:
        raise ValueError("Expected the measured enforcing ODM")
    build_from_template(args, name=NAME, source_sha=SOURCE_SHA, image_hashes=IMAGES,
                        receipt_fields={"odm_policy_sha256": odm["policy_sha256"],
                                        "wifi": "setup still blocked in the latest handset test"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "system", "vendor", "odm", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    build(parser.parse_args())
