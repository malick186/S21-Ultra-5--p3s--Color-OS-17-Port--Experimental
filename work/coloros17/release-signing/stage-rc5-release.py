#!/usr/bin/env python3
"""Derive the complete RC5 ZIP from immutable RC4 with one streamed archive copy."""

import argparse
import binascii
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile
from zipfile import ZipFile


SIGNING = Path(__file__).resolve().parent
PROJECT = SIGNING.parent
OUTPUTS = SIGNING.parents[2] / "outputs"
R4 = runpy.run_path(str(SIGNING / "stage-rc4-release.py"))
R3 = R4["R3"]
SOURCE_SCOPE = "owner-unlocked-legacy-c2-rc4"
SCOPE = "owner-unlocked-legacy-c2-rc5"
SOURCE_NAME = "SM-G998B-ColorOS-17.0.1.203-RC4-owner-signed.zip"
NAME = "SM-G998B-ColorOS-17.0.1.203-RC5-owner-signed.zip"
SOURCE_SHA = "5f127a5c98c7c41cc5829a562e07c38ec46c34ad6024cbf567ffb22bcd274466"
SOURCE_BOOT_SHA = "0830eba48438b88e7362129e2965f4f137b3aee0431cf3c7a67f06ba09b9573b"
HARDWARE_BOOT_SHA = "4b1864844bb2724280950dcc263c4133d70cf4ac16509f645c1094f20ac13159"
KERNEL_SHA = "b51524d8b537f5e06caf5dd69620efd884b9a5dd0bdf2d7350347715a428a49a"
RAMDISK_SHA = "36fa7bb67c8ca5141537258bdeacaa3ad47f6ec0d78848f0009d0169a5a192d1"
BOOT_BYTES = 67_108_864
CHUNK = 4 << 20


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def boot_parts(image):
    if len(image) != BOOT_BYTES or image[:8] != b"ANDROID!" or struct.unpack_from("<I", image, 40)[0] != 3:
        raise ValueError("Expected an exact-size Android v3 p3s BOOT image")
    kernel_bytes, ramdisk_bytes = struct.unpack_from("<II", image, 8)
    ramdisk_offset = 4096 + (kernel_bytes + 4095) // 4096 * 4096
    return image[4096:4096 + kernel_bytes], image[ramdisk_offset:ramdisk_offset + ramdisk_bytes], ramdisk_offset


def inspect_boot(candidate, proof, source_boot, avbtool):
    control_dir = PROJECT / "rc4-boot-diagnostic" / "kernel-only"
    hardware_boot = (control_dir / "boot.img").read_bytes()
    hardware = load(OUTPUTS / "SM-G998B-ColorOS-17-RC4-boot-first" / "SM-G998B-RC4-BOOT-diagnostic-android.json")
    values = {"candidate_boot_sha256": sha(candidate), "verified_hardware_diagnostic_boot_sha256": HARDWARE_BOOT_SHA,
              "unchanged_unpadded_rc4_kernel_sha256": KERNEL_SHA, "coloros_rc4_ramdisk_sha256": RAMDISK_SHA,
              "hardware_diagnostic_verified": True, "strict_enforcing_kernel": True}
    if (any(proof.get(key) != value for key, value in values.items())
            or any(proof.get(key) is not True for key in ("hardware_diagnostic_verified", "strict_enforcing_kernel"))
            or sha(hardware_boot) != HARDWARE_BOOT_SHA
            or hardware.get("expected_prereboot_boot_sha256") != HARDWARE_BOOT_SHA
            or not all(hardware.get(key) is True for key in ("diagnostic_hardware_boot_verified", "selinux_enforcing",
                                                           "live_rc4_kernel_config_matched"))):
        raise ValueError("The RC5 BOOT proof does not match the independently measured enforcing hardware diagnostic")

    source_kernel, source_ramdisk, _ = boot_parts(source_boot)
    test_kernel, _, test_start = boot_parts(hardware_boot)
    kernel, ramdisk, start = boot_parts(candidate)
    if (sha(source_kernel) != KERNEL_SHA or sha(source_ramdisk) != RAMDISK_SHA
            or kernel != test_kernel or kernel[:len(source_kernel)] != source_kernel
            or len(kernel) - len(source_kernel) != 198_656 or any(kernel[len(source_kernel):])
            or ramdisk != source_ramdisk or start != test_start
            or candidate[:12] != hardware_boot[:12] or candidate[16:4096] != hardware_boot[16:4096]):
        raise ValueError("RC5 must preserve the exact hardware-tested padded kernel and header geometry with the RC4 ramdisk")
    start_config = source_kernel.index(b"IKCFG_ST") + 8
    config = gzip.decompress(source_kernel[start_config:source_kernel.index(b"IKCFG_ED", start_config)]).decode()
    required = {"CONFIG_SECURITY_SELINUX=y", "CONFIG_SECURITY_SELINUX_ALWAYS_ENFORCE=y",
                "# CONFIG_SECURITY_SELINUX_DISABLE is not set", "# CONFIG_SECURITY_SELINUX_ALWAYS_PERMISSIVE is not set"}
    if (not required <= set(config.splitlines())
            or re.search(r"(?m)^CONFIG_(?:KSU|KSU_[^=]+|SUSFS[^=]*)=[ym]$", config)):
        raise ValueError("The embedded RC5 kernel does not preserve strict enforcing and disabled KernelSU/SUSFS")
    compare = runpy.run_path(str(PROJECT / "first-boot-audit" / "Compare-BootContainers.py"))
    avb = runpy.run_path(str(avbtool))
    old, new = [compare["read_container"](image, avb, "boot") for image in (hardware_boot, candidate)]
    signing_fields = ("key_sha256", "algorithm_type", "flags", "rollback_index", "required_libavb")
    placement = ("original_image_bytes", "signed_hash_bytes", "embedded_vbmeta_offset")
    if (not new["authenticated_signature_verified"] or not new["footer"]["signed_raw_hash_verified"]
            or any(new[field] != old[field] for field in signing_fields)
            or any(new["footer"][field] != old["footer"][field] for field in placement)
            or start + len(ramdisk) > new["footer"]["original_image_bytes"]):
        raise ValueError("The new BOOT AVB proof or its offsets differ from the measured hardware lane")
    return {**values, "bytes": len(candidate), "sha256": sha(candidate), "stored_kernel_sha256": sha(kernel),
            "kernel_sha256": sha(source_kernel), "ramdisk_sha256": sha(ramdisk), "ramdisk_offset": start,
            "embedded_avb_public_key_sha256": new["key_sha256"], "kernel_forces_selinux_enforcing": True,
            "ksu_susfs_enabled": False, **{key: new["footer"][key] for key in placement}}


def prepare(source, receipt, proof, candidate, candidate_proof, cert, avbtool):
    cert_bytes = cert.read_bytes()
    if (source.name != SOURCE_NAME or proof.get("archive") != SOURCE_NAME
            or proof.get("archive_sha256") != SOURCE_SHA or proof.get("archive_bytes") != source.stat().st_size
            or receipt.get("scope") != SOURCE_SCOPE or receipt.get("installer_revision") != 5
            or receipt.get("vbmeta_flags") != 2 or not receipt.get("recovery_installer_included")
            or receipt["signer"]["certificate_sha256"] != R4["CERT_SHA"]
            or sha(R4["SIGN"]["cert_der"](cert)) != R4["CERT_SHA"]):
        raise ValueError("Expected the exact published RC4 owner package and its receipt")

    manifest, updater, helper = (R3[name] for name in ("MANIFEST", "UPDATER", "HELPER"))
    partitions = dict(receipt["partitions"])
    changed = {"boot.img", updater, manifest}
    with ZipFile(source) as archive:
        old_boot, old_updater, old_manifest = (archive.read(name) for name in ("boot.img", updater, manifest))
        if (sha(old_boot) != SOURCE_BOOT_SHA or partitions["boot"] != {"bytes": BOOT_BYTES, "sha256": SOURCE_BOOT_SHA}
                or len(partitions) != 18 or len(archive.infolist()) != 54 or sha(archive.read(helper)) != R4["EXPECTED_HELPER"]
                or json.loads(old_manifest) != {"scope": SOURCE_SCOPE, "partitions": partitions}
                or archive.read("META-INF/com/android/otacert") != cert_bytes
                or old_updater.count(b"assert(block_image_update(") != 13
                or old_updater.count(b'") == "0" || abort("Partition readback failed");') != 18
                or b"format(" in old_updater or "recovery.img" in archive.namelist()):
            raise ValueError("The published RC4 contents no longer match the intended physical and logical installer")
        boot = inspect_boot(candidate, candidate_proof, old_boot, avbtool)
        old_digest, new_digest = SOURCE_BOOT_SHA.encode(), boot["sha256"].encode()
        if (old_digest == new_digest or old_updater.count(old_digest) != 1 or old_manifest.count(old_digest) != 1
                or old_manifest.count(SOURCE_SCOPE.encode()) != 1):
            raise ValueError("BOOT and scope must differ only at the three expected source members")
        replacements = {"boot.img": (old_boot, candidate), updater: (old_updater, old_updater.replace(old_digest, new_digest)),
                        manifest: (old_manifest, old_manifest.replace(old_digest, new_digest).replace(
                            SOURCE_SCOPE.encode(), SCOPE.encode()))}
        partitions["boot"] = {"bytes": BOOT_BYTES, "sha256": boot["sha256"]}

        central = R4["ZIP_TOOLS"]["central_crc_offsets"](archive, changed)
        patches = []
        for name, (before, after) in replacements.items():
            if len(before) != len(after):
                raise ValueError(f"Replacement would move the stored {name} member")
            local, offset = R3["stored_zip_local"](archive, archive.getinfo(name))
            crc = struct.pack("<I", binascii.crc32(after))
            patches.extend(((offset, before, after), (*local, crc), (*central[name], crc)))
        patches.sort()
        signed_end = receipt["signer"]["signed_bytes"]
        archive.fp.seek(signed_end - 20)
        tail = archive.fp.read()
        if not tail.startswith(b"PK\x05\x06") or tail[20:] != struct.pack("<H", len(archive.comment)) + archive.comment:
            raise ValueError("The published RC4 signature tail does not match its receipt")
        end = 0
        for offset, before, after in patches:
            if offset < end or len(before) != len(after) or offset + len(before) > signed_end - 20:
                raise ValueError("Unexpected overlapping or out-of-bounds ZIP patch ranges")
            end = offset + len(before)
        layout = R4["layout"](archive.infolist(), changed)
    return patches, signed_end, tail[20:], layout, changed, replacements, partitions, boot


def clone_with_patches(source, destination, patches, signed_end, tail):
    full_source = hashlib.sha256()
    unchanged = hashlib.sha256()
    with source.open("rb") as original, destination.open("xb") as clone:
        for offset, old, new in (*patches, (signed_end, b"", b"")):
            remaining = offset - original.tell()
            while remaining:
                data = original.read(min(CHUNK, remaining))
                if not data:
                    raise ValueError("The exact RC4 source ended during cloning")
                clone.write(data)
                full_source.update(data)
                unchanged.update(data)
                remaining -= len(data)
            if original.read(len(old)) != old:
                raise ValueError("The exact RC4 source changed in a byte range selected for replacement")
            full_source.update(old)
            clone.write(new)
        suffix = original.read()
        full_source.update(suffix)
        if suffix != tail or full_source.hexdigest() != SOURCE_SHA:
            raise ValueError("The immutable RC4 input changed during the clone")
        clone.write(b"\0\0")
        clone.flush()
        os.fsync(clone.fileno())
    return unchanged.hexdigest()


class UnchangedPrefixDigest:
    """Hash both archives' exact unchanged ranges during the output CMS read."""

    def __init__(self, patches, signed_end):
        previous = 0
        ranges = []
        for offset, old, _ in (*patches, (signed_end, b"", b"")):
            if offset > previous:
                ranges.append((previous, offset))
            previous = offset + len(old)
        self.ranges = iter(ranges)
        self.current = next(self.ranges, None)
        self.position = 0
        self.digest = hashlib.sha256()

    def observe(self, chunk):
        end = self.position + len(chunk)
        while self.current is not None:
            first, limit = self.current
            if first >= end:
                break
            start = max(first, self.position)
            self.digest.update(memoryview(chunk)[start - self.position:min(limit, end) - self.position])
            if limit > end:
                break
            self.current = next(self.ranges, None)
        self.position = end

    def finish(self, signed_end):
        if self.current is not None or self.position != signed_end:
            raise ValueError("The output CMS pass did not cover the full expected unchanged ranges")
        return self.digest.hexdigest()


def derive(source, candidate_path, candidate_proof, output, output_proof, avbtool, key, cert):
    output_receipt = output.with_suffix(".zip.receipt.json")
    if (output.name != NAME or len({output.resolve(), output_receipt.resolve(), output_proof.resolve()}) != 3
            or any(path.exists() or path.is_symlink() for path in (output, output_receipt, output_proof))
            or output.parent.stat().st_dev != output_proof.parent.stat().st_dev):
        raise ValueError("Use new RC5 archive and receipt paths on one allocation volume")
    receipt = load(source.with_suffix(".zip.receipt.json"))
    proof = load(source.with_name("SM-G998B-ColorOS-17-RC4-signature-verification.json"))
    if shutil.disk_usage(output.parent).free < source.stat().st_size + (16 << 20):
        raise ValueError("The output volume lacks space for one RC4-sized clone and receipt staging")
    if subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout"]) != subprocess.check_output(
            ["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"]):
        raise ValueError("The configured owner key differs from the pinned certificate")
    patches, signed_end, tail, layout, changed, replacements, partitions, boot = prepare(
        source, receipt, proof, candidate_path.read_bytes(), load(candidate_proof), cert, avbtool)
    print("Verifying the published RC4 owner signature and full archive digest.", flush=True)
    if R4["VERIFY"](source, cert)["archive_sha256"] != SOURCE_SHA:
        raise ValueError("The published RC4 input failed independent owner CMS verification")

    published = []
    with tempfile.TemporaryDirectory(prefix="rc5-staging-", dir=output.parent) as directory:
        staged = Path(directory) / output.name
        staged_receipt = staged.with_suffix(".zip.receipt.json")
        staged_proof = Path(directory) / "independent-proof.json"
        print("Streaming one RC5 clone and replacing its three stored members.", flush=True)
        source_unchanged = clone_with_patches(source, staged, patches, signed_end, tail)
        with ZipFile(staged) as archive:
            if (R4["layout"](archive.infolist(), changed) != layout
                    or any(archive.read(name) != new for name, (_, new) in replacements.items())
                    or json.loads(archive.read(R3["MANIFEST"])) != {"scope": SCOPE, "partitions": partitions}):
                raise ValueError("The RC5 ZIP member layout or changed-member readback differs")

        new_receipt = {key_name: value for key_name, value in receipt.items()
                       if key_name not in {"preserved_rc3_backup", "rc4_boot_delivery", "source_rc3_archive_sha256"}}
        new_metadata = {
            "installer_revision": 6, "source_rc4_archive_sha256": SOURCE_SHA,
            "unchanged_preflight_helper_sha256": R4["EXPECTED_HELPER"], "rc5_boot_delivery": {"boot": boot},
            "changed_zip_members": sorted(changed), "unchanged_signed_range_sha256": source_unchanged,
            "all_13_logical_payload_members_and_transfers_byte_identical_to_rc4": True,
            "live_boot_and_selinux_verified": False,
        }
        print("Applying the existing owner signature and independently verifying RC5.", flush=True)
        signer = R4["SIGN"]["sign_zip"](staged, key, cert)
        if signer["signed_bytes"] != signed_end:
            raise ValueError("The staged RC5 signed prefix moved")
        new_receipt.update(scope=SCOPE, partitions=partitions, signer=signer, **new_metadata)
        staged_receipt.write_text(json.dumps(new_receipt, indent=2) + "\n", encoding="utf-8")
        digest = UnchangedPrefixDigest(patches, signed_end)
        independent = R4["VERIFY"](staged, cert, signed_chunk_observer=digest.observe)
        if digest.finish(signed_end) != source_unchanged:
            raise ValueError("The RC5 CMS pass measured changed bytes outside the three permitted members and their CRCs")
        independent.update(new_metadata, unchanged_ranges_independently_verified=True)
        new_receipt["unchanged_ranges_independently_verified"] = True
        staged_receipt.write_text(json.dumps(new_receipt, indent=2) + "\n", encoding="utf-8")
        staged_proof.write_text(json.dumps(independent, indent=2) + "\n", encoding="utf-8")
        try:
            for temporary, final in ((staged_receipt, output_receipt), (staged_proof, output_proof), (staged, output)):
                os.link(temporary, final)
                published.append(final)
        except OSError:
            for final in published:
                final.unlink()
            raise
    print(f"{independent['archive_sha256']}  {output}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("source-rc4", "candidate-boot", "candidate-proof", "output-zip", "output-proof"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--avbtool", type=Path, default=PROJECT / "donor-research" / "aosp-avbtool-native.py")
    parser.add_argument("--owner-key", type=Path, default=PROJECT / "owner-signing" / "package.pem")
    parser.add_argument("--owner-certificate", type=Path, default=PROJECT / "owner-signing" / "package.x509.pem")
    args = parser.parse_args()
    try:
        derive(args.source_rc4, args.candidate_boot, args.candidate_proof, args.output_zip, args.output_proof,
               args.avbtool, args.owner_key, args.owner_certificate)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Cannot derive RC5: {error}\n")


if __name__ == "__main__":
    main()
