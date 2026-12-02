#!/usr/bin/env python3
"""Sign the exact owner recovery and only its C2 top VBMeta chain replacement."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile


BLOCK = 4096
CHAIN_SLOT = 6


def digest(data):
    return hashlib.sha256(data).hexdigest()


def aligned(length):
    return ((length + BLOCK - 1) // BLOCK) * BLOCK


def read_ap(archive, partition, tool):
    with archive.extractfile(f"{partition}.img.lz4") as member:
        return tool("lz4", "-dc", input_data=member.read())


def public_from_header(header, blob):
    offset = header.SIZE + header.authentication_data_block_size + header.public_key_offset
    return blob[offset:offset + header.public_key_size]


def sign_metadata(avb, original, descriptors, key):
    return avb._generate_vbmeta_blob(
        algorithm_name="SHA256_RSA4096", key_path=str(key), public_key_metadata_path=None,
        descriptors=descriptors, chain_partitions_use_ab=None, chain_partitions_do_not_use_ab=None,
        rollback_index=original.rollback_index, flags=original.flags,
        rollback_index_location=original.rollback_index_location, props=None, props_from_file=None,
        kernel_cmdlines=None, setup_rootfs_from_kernel=None, ht_desc_to_setup=None,
        include_descriptors_from_image=None, signing_helper=None, signing_helper_with_files=None,
        release_string=original.release_string, append_to_release_string=None,
        required_libavb_version_minor=original.required_libavb_version_minor,
    )


def verify_envelope_invariants(old, updated):
    fields = (
        "algorithm_type", "flags", "rollback_index", "rollback_index_location",
        "required_libavb_version_major", "required_libavb_version_minor",
    )
    if any(getattr(old, field) != getattr(updated, field) for field in fields):
        raise ValueError("A cryptographic or rollback envelope field differs from stock C2")


def put_footer(module, raw, blob, capacity):
    footer = module["AvbFooter"]()
    footer.original_image_size = len(raw)
    footer.vbmeta_offset = aligned(len(raw))
    footer.vbmeta_size = len(blob)
    end = footer.vbmeta_offset + aligned(len(blob))
    if end > capacity - BLOCK:
        raise ValueError("The real signed metadata and footer exceed the recovery PIT capacity")
    return raw.ljust(footer.vbmeta_offset, b"\0") + blob.ljust(
        capacity - footer.vbmeta_offset - module["AvbFooter"].SIZE, b"\0") + footer.encode()


def verify_android_recovery_prefix(raw, module):
    if raw[:8] != b"ANDROID!" or struct.unpack_from("<I", raw, 40)[0] != 2:
        raise ValueError("The exact expected Android recovery header v2 is required")
    if raw[-module["AvbFooter"].SIZE:][:4] == b"AVBf":
        raise ValueError("Use the raw repacked recovery, before appending a VBMeta footer")


def bootstrap(project, avbtool, raw_recovery, top_key, child_key, output):
    tools = runpy.run_path(str(project / "release-signing" / "inspect-trust.py"))
    proof = runpy.run_path(str(project / "overlay-build" / "prove-avb-chain.py"))
    module = runpy.run_path(str(avbtool))
    avb = module["Avb"]()
    signed = proof["require_signed"]
    tool = tools["tool"]
    trust = json.loads((project / "release-signing" / "trust-evidence.json").read_text())
    limits = trust["selected_partition_bytes"]
    ap, = (project / "firmware" / "stock" / "verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    raw = raw_recovery.read_bytes()
    verify_android_recovery_prefix(raw, module)
    with tempfile.TemporaryDirectory(prefix="p3s-c2-recovery-bootstrap-") as work:
        work = Path(work)
        stock_top_path = work / "stock-vbmeta.img"
        stock_recovery_path = work / "stock-recovery.img"
        with tarfile.open(ap, mode="r:") as archive:
            stock_top_path.write_bytes(read_ap(archive, "vbmeta", tool))
            stock_recovery_path.write_bytes(read_ap(archive, "recovery", tool))
        old_top, original, old_top_blob, _ = signed(module, avb, stock_top_path)
        old_child, original_child, old_child_blob, _ = signed(module, avb, stock_recovery_path)
        stock_key_hash = trust["stock_c2"]["vbmeta"]["embedded_public_key_sha256"]
        if digest(public_from_header(old_top, old_top_blob)) != stock_key_hash:
            raise ValueError("Top VBMeta does not match the known stock C2 public key")
        index, = (i for i, item in enumerate(original)
                  if isinstance(item, module["AvbChainPartitionDescriptor"]) and item.partition_name == "recovery")
        chain = original[index]
        if chain.rollback_index_location != CHAIN_SLOT:
            raise ValueError("The C2 recovery chain does not have its expected rollback location")
        if chain.public_key != public_from_header(old_child, old_child_blob):
            raise ValueError("The stock recovery signer differs from its signed OEM chain entry")
        h, = (row for row in original_child if isinstance(row, module["AvbHashDescriptor"])
              and row.partition_name == "recovery")
        stock_recovery = stock_recovery_path.read_bytes()
        expected_stock_digest = hashlib.new(h.hash_algorithm, h.salt + stock_recovery[:h.image_size]).digest()
        if expected_stock_digest != h.digest:
            raise ValueError("Original C2 recovery payload hash mismatch")

        top_public = module["RSAPublicKey"](str(top_key)).encode()
        child_public = module["RSAPublicKey"](str(child_key)).encode()
        if top_public == child_public or top_public == public_from_header(old_top, old_top_blob):
            raise ValueError("Separate local AVB top and recovery signing identities are required")
        new_child_hash = module["AvbHashDescriptor"]()
        new_child_hash.image_size = len(raw)
        new_child_hash.partition_name = "recovery"
        new_child_hash.hash_algorithm = "sha256"
        new_child_hash.salt = os.urandom(32)
        new_child_hash.digest = hashlib.sha256(new_child_hash.salt + raw).digest()
        new_child_hash.flags = h.flags
        child_blob = sign_metadata(avb, old_child, [new_child_hash], child_key)
        recovery = put_footer(module, raw, child_blob, limits["recovery"])

        replacement = module["AvbChainPartitionDescriptor"](chain.encode())
        replacement.public_key = child_public
        expected = [item.encode() for item in original]
        descriptors = list(original)
        descriptors[index] = replacement
        top_blob = sign_metadata(avb, old_top, descriptors, top_key)
        if len(top_blob) > limits["vbmeta"]:
            raise ValueError("Owner root VBMeta exceeds the original C2 PIT capacity")
        vbmeta = top_blob.ljust(limits["vbmeta"], b"\0")
        generated_recovery = work / "recovery.img"
        generated_root = work / "vbmeta.img"
        generated_recovery.write_bytes(recovery)
        generated_root.write_bytes(vbmeta)
        new_top, top_descriptors, verified_top, _ = signed(module, avb, generated_root)
        new_child, child_hashes, verified_child, _ = signed(module, avb, generated_recovery)
        verify_envelope_invariants(old_top, new_top)
        verify_envelope_invariants(old_child, new_child)
        if public_from_header(new_top, verified_top) != top_public:
            raise ValueError("The replacement top VBMeta contains the wrong local root identity")
        after = [row.encode() for row in top_descriptors]
        if len(after) != len(expected) or [
            i for i, (before, later) in enumerate(zip(expected, after, strict=True)) if before != later
        ] != [index]:
            raise ValueError("Recovery owner bootstrap changed an unintended top VBMeta descriptor")
        if after[index] != replacement.encode() or public_from_header(new_child, verified_child) != replacement.public_key:
            raise ValueError("The recovery child key differs from the owner chain key")
        if [row.encode() for row in child_hashes] != [new_child_hash.encode()] or recovery[:len(raw)] != raw:
            raise ValueError("The owner-signed recovery payload or child descriptor differs")
        process = subprocess.run(
            ["python3", str(avbtool), "verify_image", "--image", str(generated_recovery), "--key", str(child_key)],
            capture_output=True, check=True,
        )
        if b"Successfully verified sha256 hash" not in process.stdout:
            raise ValueError("Independent AOSP recovery hash verification receipt is missing")

    output.mkdir()
    (output / "recovery.img").write_bytes(recovery)
    (output / "vbmeta.img").write_bytes(vbmeta)
    result = {
        "scope": "Host-signed recovery-only bootstrap for already unlocked SM-G998B/C2. "
                 "No change or trust assertion on the handset.",
        "target_model": "SM-G998B", "target_stock_build": "G998BXXSJHZC2",
        "root_vbmeta_sha256": digest(vbmeta), "root_vbmeta_bytes": len(vbmeta),
        "root_public_key_sha256": digest(top_public), "top_flags": new_top.flags,
        "recovery_sha256": digest(recovery), "recovery_partition_bytes": len(recovery),
        "recovery_raw_sha256": digest(raw), "recovery_raw_bytes": len(raw),
        "recovery_public_key_sha256": digest(child_public), "recovery_flags": new_child.flags,
        "recovery_child_rollback_location": CHAIN_SLOT,
        "root_rollback_index": new_top.rollback_index,
        "recovery_rollback_index": new_child.rollback_index,
        "original_top_preserved_descriptor_count": len(after) - 1,
        "replacement_recovery_chain_descriptor_sha256": digest(after[index]),
        "original_OEM_top_key_metadata_bytes": old_top.public_key_metadata_size,
        "original_OEM_recovery_key_metadata_bytes": old_child.public_key_metadata_size,
        "replacement_owner_key_metadata_bytes": new_top.public_key_metadata_size,
        "unchanged_recovery_prefix": True,
        "aosp_recovery_signature_and_hash_verified": True,
        "device_acceptance_verified": False,
    }
    (output / "bootstrap-receipt.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("project", "avbtool", "raw_recovery", "top_key", "recovery_key", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    result = bootstrap(args.project.resolve(), args.avbtool.resolve(), args.raw_recovery,
                       args.top_key, args.recovery_key, args.output)
    print(f"Signed recovery and C2 top using flags zero, with {result['original_top_preserved_descriptor_count']} "
          "untouched OEM descriptors. Host proof complete.")


if __name__ == "__main__":
    main()
