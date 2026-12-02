#!/usr/bin/env python3
"""Derive the owner-signed RC6 OTA from RC5 in a single output-volume staging copy."""

import argparse
from copy import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile
from zipfile import BadZipFile, ZIP_STORED, ZipFile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
R4 = runpy.run_path(str(HERE / "stage-rc4-release.py"))
R3 = R4["R3"]
BUILD = R4["BUILD"]
SOURCE_SCOPE = "owner-unlocked-legacy-c2-rc5"
SCOPE = "owner-unlocked-legacy-c2-rc6"
NAME = "SM-G998B-ColorOS-17.0.1.203-RC6-owner-signed.zip"
SOURCE_NAME = NAME.replace("-RC6-", "-RC5-")
PROOF_NAME = "SM-G998B-ColorOS-17-RC6-signature-verification.json"
SOURCE_PROOF_NAME = PROOF_NAME.replace("-RC6-", "-RC5-")
SOURCE_SHA = "f62253289bf410f8d37a024c1bc9e900b454af77b6dfb0e8aa8950fecc4356fc"
SOURCE_BYTES = 8_011_864_615
BOOT_SHA = "f22db89f8f3ef694cbd164a4eb88a459b7f23a485625a402925a1b8a01cf5354"
BOOT_BYTES = 67_108_864
KERNEL_SHA = "72fa259ddd28fd765149030658fcf644b0bccf622a081c1204496945ae9d190b"
POLICY_SHA = "b9137667beb4792609d5335a7f04ce7c58f86bd0733c30c9ec3eaa4903ec9e95"
POLICY_FILES = {
    "vendor": {"/etc/selinux/plat_pub_versioned.cil":
               "5418620a26fcbe0b278e79b71d033e9e2c2c94c418e526a91589fec2c98b9fef"},
    "odm": {"/etc/selinux/odm_sepolicy.cil":
            "7d2315760e674cd65b0dacc8df4be19a325e7bed96e9bdcf0568c4e60760d939",
            "/etc/selinux/precompiled_sepolicy": POLICY_SHA},
}
PARTITIONS = ("vendor", "odm")
MANIFEST, UPDATER, HELPER = (R3[name] for name in ("MANIFEST", "UPDATER", "HELPER"))
CHANGED = {MANIFEST, UPDATER, *(f"{part}.new.dat.br" for part in PARTITIONS)}
CHUNK = 4 << 20


def digest(data):
    return sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def write_json(path, data):
    with path.open("xb") as stream:
        stream.write((json.dumps(data, indent=2) + "\n").encode())
        stream.flush()
        os.fsync(stream.fileno())


def hex_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def artifact_path(receipt_path, value, size):
    path = (receipt_path.parent / value).resolve(strict=True)
    if type(size) is not int or size <= 0 or not path.is_file() or path.stat().st_size != size:
        raise ValueError(f"Unexpected artifact size for {path}")
    return path


def read_delivery(receipt_path, test_path):
    delivery_bytes, test_bytes = receipt_path.read_bytes(), test_path.read_bytes()
    delivery, test = json.loads(delivery_bytes), json.loads(test_bytes)
    policy = delivery["policy_sha256"]
    if (policy != POLICY_SHA or test.get("policy_sha256") != policy
            or test.get("rc5_padded_kernel_sha256") != KERNEL_SHA
            or test.get("selinux_enforcing") is not True or test.get("property_area_initialized") is not True
            or test.get("all_active_property_contexts_initialized") is not True):
        raise ValueError("The delivered policy and kernel must match the passing full enforcing property-area host test")
    if set(delivery["partitions"]) != set(PARTITIONS):
        raise ValueError("Exactly vendor and odm replacement receipts are required")
    for part, item in delivery["partitions"].items():
        if not all(hex_sha(item.get(key)) for key in ("image_sha256", "data_sha256", "transfer_list_sha256")):
            raise ValueError(f"Missing exact digest evidence for {part}")
        item["image_path"] = artifact_path(receipt_path, item["image_path"], item["image_bytes"])
        item["data_path"] = artifact_path(receipt_path, item["data_path"], item["data_bytes"])
    return delivery, digest(delivery_bytes), digest(test_bytes)


def verify_image_policies(delivery):
    for part, paths in POLICY_FILES.items():
        image = delivery["partitions"][part]["image_path"]
        for path, expected in paths.items():
            result = subprocess.check_output(["debugfs", "-R", f"cat {path}", str(image)],
                                             stderr=subprocess.PIPE)
            if digest(result) != expected:
                raise ValueError(f"The raw {part} image's {path} differs from the approved RC6 policy delivery")


def validate_source(source, receipt, proof, certificate):
    boot = receipt["rc5_boot_delivery"]["boot"]
    if (source.name != SOURCE_NAME or proof.get("archive") != SOURCE_NAME
            or source.stat().st_size != SOURCE_BYTES or proof.get("archive_bytes") != SOURCE_BYTES
            or proof.get("archive_sha256") != SOURCE_SHA
            or proof.get("official_openssl_detached_cms_verified_with_exact_owner_certificate") is not True
            or proof.get("owner_certificate_sha256_der") != R4["CERT_SHA"]
            or receipt["signer"]["certificate_sha256"] != R4["CERT_SHA"]
            or digest(R4["SIGN"]["cert_der"](certificate)) != R4["CERT_SHA"]
            or any(item["scope"] != SOURCE_SCOPE or item.get("installer_revision") != 6
                   for item in (receipt, proof))
            or receipt.get("model") != "SM-G998B" or receipt.get("vbmeta_flags") != 2
            or proof.get("avb_flags") != 2 or proof.get("payload_partitions") != 18
            or receipt.get("all_payloads_verified_in_zip") is not True
            or receipt.get("recovery_installer_included") is not True
            or receipt.get("liblp_exact_layout_readback") is not True
            or any(item.get("unchanged_preflight_helper_sha256") != R4["EXPECTED_HELPER"]
                   for item in (receipt, proof))
            or receipt["partitions"]["boot"] != {"bytes": BOOT_BYTES, "sha256": BOOT_SHA}
            or proof["rc5_boot_delivery"]["boot"] != boot
            or boot.get("sha256") != BOOT_SHA or boot.get("bytes") != BOOT_BYTES
            or boot.get("kernel_forces_selinux_enforcing") is not True
            or boot.get("ksu_susfs_enabled") is not False):
        raise ValueError("Expected the exact published RC5 archive and its enforcing owner signature proof")
    expected_parts = set(BUILD["PARTITIONS"]) | set(BUILD["PHYSICAL_ORDER"])
    if set(receipt["partitions"]) != expected_parts:
        raise ValueError("The RC5 receipt must have the exact 13 logical and five physical payloads")


def prepare_changes(archive, receipt, delivery):
    parts = receipt["partitions"]
    old_manifest = archive.read(MANIFEST)
    old_updater = archive.read(UPDATER)
    helper = archive.read(HELPER)
    if (json.loads(old_manifest) != {"scope": SOURCE_SCOPE, "partitions": parts}
            or old_manifest.count(SOURCE_SCOPE.encode()) != 1 or digest(helper) != R4["EXPECTED_HELPER"]
            or len(archive.infolist()) != 54 or len(set(archive.namelist())) != 54
            or b"format(" in old_updater or "recovery.img" in archive.namelist()
            or old_updater.count(b"assert(block_image_update(") != 13
            or old_updater.count(b'") == "0" || abort("Partition readback failed");') != 18):
        raise ValueError("The exact RC5 archive manifest, stock helper or writer contract differs")

    new_parts = dict(parts)
    new_manifest = old_manifest.replace(SOURCE_SCOPE.encode(), SCOPE.encode())
    new_updater = old_updater
    for part, item in delivery["partitions"].items():
        blocks = BUILD["image_blocks"](parts[part]["bytes"])
        transfer = archive.read(f"{part}.transfer.list")
        old_sha = parts[part]["sha256"].encode()
        new_sha = item["image_sha256"].encode()
        readback = f'map_partition("{part}"), "{blocks}", "'.encode()
        if (item["image_bytes"] != parts[part]["bytes"] or old_sha == new_sha
                or transfer != BUILD["transfer"](item["image_bytes"]).encode()
                or digest(transfer) != item["transfer_list_sha256"]
                or archive.getinfo(f"{part}.patch.dat").file_size != 0
                or old_updater.count(old_sha) != 1 or (readback + old_sha + b'"') not in old_updater
                or old_manifest.count(old_sha) != 1):
            raise ValueError(f"{part} delivery would change the logical layout, transfer or readback contract")
        new_updater = new_updater.replace(readback + old_sha, readback + new_sha)
        new_manifest = new_manifest.replace(old_sha, new_sha)
        new_parts[part] = {"bytes": item["image_bytes"], "sha256": item["image_sha256"]}
    if (len(new_updater) != len(old_updater) or len(new_manifest) != len(old_manifest)
            or json.loads(new_manifest) != {"scope": SCOPE, "partitions": new_parts}):
        raise ValueError("The RC6 updater and manifest differ beyond the approved digest and scope substitutions")
    return {MANIFEST: new_manifest, UPDATER: new_updater}, new_parts


def extra_without_zip64(extra):
    retained = bytearray()
    while extra:
        tag, size = struct.unpack_from("<HH", extra)
        if 4 + size > len(extra):
            raise ValueError("Invalid ZIP extra field length")
        if tag != 1:
            retained.extend(extra[:4 + size])
        extra = extra[4 + size:]
    return bytes(retained)


def stored_layout(archive):
    layout = {}
    ranges = {}
    force_zip64 = {}
    start = 0
    for entry in archive.infolist():
        if entry.filename in layout or entry.compress_type != ZIP_STORED or entry.flag_bits != 0:
            raise ValueError("The measured RC5 lane requires unique, unencrypted ZIP_STORED members")
        _, offset = R3["stored_zip_local"](archive, entry)
        if entry.header_offset != start or offset + entry.file_size > archive.start_dir:
            raise ValueError(f"Unexpected local ZIP range for {entry.filename}")
        layout[entry.filename] = (entry.date_time, entry.create_system, entry.create_version, entry.extract_version,
                                  entry.reserved, entry.external_attr, entry.internal_attr, entry.comment,
                                  extra_without_zip64(entry.extra), entry.compress_type, entry.flag_bits)
        force_zip64[entry.filename] = offset - entry.header_offset - 30 - len(entry.filename.encode()) == 20
        start = offset + entry.file_size
        ranges[entry.filename] = (offset, start)
    if start != archive.start_dir:
        raise ValueError("Unexpected bytes between stored ZIP data and its central directory")
    return layout, ranges, force_zip64


class StoredDigests:
    """Measure raw member bytes during a complete independent signed-prefix read."""

    def __init__(self, ranges):
        self.digests = {name: sha256() for name in ranges}
        self.ranges = iter((start, end, self.digests[name]) for name, (start, end) in ranges.items())
        self.current = next(self.ranges, None)
        self.offset = 0

    def observe(self, chunk):
        end = self.offset + len(chunk)
        view = memoryview(chunk)
        while self.current is not None:
            start, limit, member = self.current
            if start >= end:
                break
            member.update(view[max(start, self.offset) - self.offset:min(limit, end) - self.offset])
            if limit > end:
                break
            self.current = next(self.ranges, None)
        self.offset = end

    def finish(self, signed_end):
        if self.current is not None or self.offset != signed_end:
            raise ValueError("CMS verification did not cover all stored member ranges")
        return {name: item.hexdigest() for name, item in self.digests.items()}


def rebuild(source_archive, destination, zip64, small_changes, delivery):
    replacement_data = {f"{part}.new.dat.br": item for part, item in delivery["partitions"].items()}
    with destination.open("xb") as stream:
        with ZipFile(stream, "w", allowZip64=True, compression=ZIP_STORED) as target:
            for original in source_archive.infolist():
                name = original.filename
                entry = copy(original)
                entry.extra = extra_without_zip64(entry.extra)
                if name in small_changes:
                    value = small_changes[name]
                    entry.file_size = len(value)
                    with target.open(entry, "w", force_zip64=zip64[name]) as member:
                        member.write(value)
                    continue
                if name in replacement_data:
                    item = replacement_data[name]
                    entry.file_size = item["data_bytes"]
                    with item["data_path"].open("rb") as payload, target.open(
                            entry, "w", force_zip64=zip64[name]) as member:
                        h = sha256()
                        total = 0
                        while chunk := payload.read(CHUNK):
                            total += len(chunk)
                            if total > item["data_bytes"]:
                                raise ValueError(f"{name} grew after delivery verification")
                            h.update(chunk)
                            member.write(chunk)
                    if total != item["data_bytes"] or h.hexdigest() != item["data_sha256"]:
                        raise ValueError(f"The delivered {name} bytes changed or differ from the receipt")
                    continue
                with source_archive.open(original) as payload, target.open(
                        entry, "w", force_zip64=zip64[name]) as member:
                    shutil.copyfileobj(payload, member, CHUNK)
        stream.flush()
        os.fsync(stream.fileno())


def read_back_delivery(archive, delivery):
    for part, item in delivery["partitions"].items():
        name = f"{part}.new.dat.br"
        if archive.getinfo(name).file_size != item["data_bytes"]:
            raise ValueError(f"Unexpected staged {name} ZIP size")
        with archive.open(name) as compressed, item["image_path"].open("rb") as image:
            image_hash = sha256()
            image_bytes = 0

            def compare(stream):
                nonlocal image_bytes
                while chunk := stream.read(CHUNK):
                    image_bytes += len(chunk)
                    if image_bytes > item["image_bytes"] or image.read(len(chunk)) != chunk:
                        raise ValueError(f"The staged {name} does not decompress to the delivered image")
                    image_hash.update(chunk)

            BUILD["compressed_stream"](iter(lambda: compressed.read(CHUNK), b""), ["-d", "-c"], compare)
            if image.read(1) or image_bytes != item["image_bytes"] or image_hash.hexdigest() != item["image_sha256"]:
                raise ValueError(f"The staged {name} image digest or length differs")


def publish(pairs):
    linked = []
    try:
        for staged, final in pairs:
            os.link(staged, final)
            linked.append(final)
    except OSError:
        for final in reversed(linked):
            final.unlink()
        raise


def derive(source, images, properties_test, output_dir, owner_key, certificate):
    output_dir = output_dir.resolve(strict=True)
    output = output_dir / NAME
    receipt_path = output.with_suffix(".zip.receipt.json")
    proof_path = output_dir / PROOF_NAME
    if any(path.exists() or path.is_symlink() for path in (output, receipt_path, proof_path)):
        raise FileExistsError("Use an output directory with unused RC6 archive and receipt names")

    receipt = load(source.with_suffix(".zip.receipt.json"))
    proof = load(source.with_name(SOURCE_PROOF_NAME))
    validate_source(source, receipt, proof, certificate)
    delivery, images_receipt_sha, properties_test_sha = read_delivery(images, properties_test)
    verify_image_policies(delivery)
    if subprocess.check_output(["openssl", "pkey", "-in", str(owner_key), "-pubout"]) != subprocess.check_output(
            ["openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"]):
        raise ValueError("The signing key does not match the pinned owner certificate")

    with ZipFile(source) as original:
        layout, ranges, zip64 = stored_layout(original)
        small_changes, new_parts = prepare_changes(original, receipt, delivery)
        size_delta = sum(item["data_bytes"] - original.getinfo(f"{part}.new.dat.br").file_size
                         for part, item in delivery["partitions"].items())
        if shutil.disk_usage(output_dir).free < SOURCE_BYTES + size_delta + (32 << 20):
            raise ValueError("The output volume lacks space for the single streaming RC6 ZIP and evidence")
        source_digest = StoredDigests(ranges)
        print("Checking the immutable RC5 owner signature and measuring the source member bytes.", flush=True)
        verified_source = R4["VERIFY"](source, certificate, signed_chunk_observer=source_digest.observe)
        source_digests = source_digest.finish(receipt["signer"]["signed_bytes"])
        if verified_source["archive_sha256"] != SOURCE_SHA or source_digests["boot.img"] != BOOT_SHA:
            raise ValueError("The immutable RC5 archive or its padded BOOT failed readback")

        with tempfile.TemporaryDirectory(prefix="rc6-staging-", dir=output_dir) as scratch:
            stage = Path(scratch)
            staged = stage / NAME
            staged_receipt = stage / receipt_path.name
            staged_proof = stage / proof_path.name
            print("Streaming RC6 to the output volume with two replacement partition deliveries.", flush=True)
            rebuild(original, staged, zip64, small_changes, delivery)
            with ZipFile(staged) as archive:
                new_layout, new_ranges, new_zip64 = stored_layout(archive)
                if (list(new_layout) != list(layout) or new_layout != layout or new_zip64 != zip64
                        or any(archive.read(name) != data for name, data in small_changes.items())):
                    raise ValueError("The staged RC6 member order, ZIP storage layout or small replacements differ")
                print("Comparing the staged Brotli payloads with their full raw vendor and odm images.", flush=True)
                read_back_delivery(archive, delivery)

            evidence = {
                "source_rc5_archive_sha256": SOURCE_SHA,
                "installer_revision": 7,
                "unchanged_preflight_helper_sha256": R4["EXPECTED_HELPER"],
                "rc6_boot_delivery": receipt["rc5_boot_delivery"],
                "rc6_policy_sha256": delivery["policy_sha256"],
                "embedded_policy_file_sha256_verified_from_images": POLICY_FILES,
                "images_receipt_sha256": images_receipt_sha,
                "properties_test_proof_sha256": properties_test_sha,
                "property_area_initialized_in_enforcing_host_test": True,
                "partition_deliveries": {part: {key: item[key] for key in (
                    "image_bytes", "image_sha256", "data_bytes", "data_sha256", "transfer_list_sha256")}
                    for part, item in delivery["partitions"].items()},
                "changed_zip_members": sorted(CHANGED),
                "unchanged_zip_member_payloads": {name: value for name, value in source_digests.items()
                                                  if name not in CHANGED},
                "unchanged_zip_member_storage_method_and_payloads_independently_verified": True,
                "live_boot_and_selinux_verified": False,
            }
            inherited = {name: receipt[name] for name in ("model", "recovery_installer_included",
                         "liblp_exact_layout_readback", "vbmeta_flags", "preflight_boot_guard")}
            print("Signing RC6 with the pinned owner key, then verifying CMS and all unchanged member bytes.", flush=True)
            signer = R4["SIGN"]["sign_zip"](staged, owner_key, certificate)
            write_json(staged_receipt, {**inherited, **evidence, "scope": SCOPE, "partitions": new_parts,
                                       "all_payloads_verified_in_zip": True, "signer": signer})
            archive_digest = StoredDigests(new_ranges)
            independent = R4["VERIFY"](staged, certificate, signed_chunk_observer=archive_digest.observe)
            output_digests = archive_digest.finish(signer["signed_bytes"])
            expected_digests = dict(source_digests)
            expected_digests.update({name: digest(data) for name, data in small_changes.items()})
            expected_digests.update({f"{part}.new.dat.br": item["data_sha256"]
                                     for part, item in delivery["partitions"].items()})
            if (output_digests != expected_digests or independent["scope"] != SCOPE
                    or {name for name in source_digests if source_digests[name] != output_digests[name]} != CHANGED):
                raise ValueError("Independent verification found differences outside the four allowed ZIP members")
            independent.update(evidence)
            write_json(staged_proof, independent)
            with staged.open("r+b") as stream:
                os.fsync(stream.fileno())
            publish(((staged_receipt, receipt_path), (staged_proof, proof_path), (staged, output)))
    print(f"{independent['archive_sha256']}  {output}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("source-zip", "images-receipt", "properties-test-proof", "output-dir"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--owner-key", type=Path, default=PROJECT / "owner-signing" / "package.pem")
    parser.add_argument("--owner-certificate", type=Path, default=PROJECT / "owner-signing" / "package.x509.pem")
    args = parser.parse_args()
    try:
        derive(args.source_zip, args.images_receipt, args.properties_test_proof,
               args.output_dir, args.owner_key, args.owner_certificate)
    except (OSError, ValueError, KeyError, TypeError, struct.error, BadZipFile, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Cannot derive RC6: {error}\n")


if __name__ == "__main__":
    main()
