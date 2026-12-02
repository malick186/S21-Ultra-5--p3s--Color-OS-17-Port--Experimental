#!/usr/bin/env python3
"""Prove an offline AVB child chain with throwaway keys and disposable image copies."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tarfile
import tempfile


REBUILT = ("system", "system_ext")
AUXILIARY = ("my_product", "my_engineering", "my_carrier", "my_region",
             "my_heytap", "my_stock", "my_bigball", "my_manifest")
PARTITIONS = (*REBUILT, "vendor", "product", "odm", *AUXILIARY)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tool(*args, input_data=None):
    return subprocess.run([str(arg) for arg in args], input=input_data, check=True,
                          capture_output=True).stdout


def parse(avb_module, avb, path):
    data = avb_module["ImageHandler"](str(path), read_only=True)
    footer, header, descriptors, limit = avb._parse_image(data)
    data.seek(footer.vbmeta_offset if footer else 0)
    signed_blob = data.read(header.SIZE + header.authentication_data_block_size + header.auxiliary_data_block_size)
    return header, descriptors, signed_blob, limit


def require_signed(avb_module, avb, path):
    header, descriptors, blob, limit = parse(avb_module, avb, path)
    if header.algorithm_type == 0 or header.flags != 0:
        raise ValueError(f"Unsigned or nonzero VBMeta flags for {path.name}")
    if not avb_module["verify_vbmeta_signature"](header, blob):
        raise ValueError(f"Invalid VBMeta signature in {path.name}")
    return header, descriptors, blob, limit


def filtered(module, descriptors, names):
    records = {}
    for entry in descriptors:
        if isinstance(entry, module["AvbHashtreeDescriptor"]) and entry.partition_name in names:
            if entry.partition_name in records:
                raise ValueError(f"Repeated descriptor for {entry.partition_name}")
            records[entry.partition_name] = entry
    if set(records) != set(names):
        raise ValueError(f"Missing hashtree descriptors: {set(names) - records.keys()}")
    return records


def signed_blob(avb, key, entries, chains=None):
    return avb._generate_vbmeta_blob(
        algorithm_name="SHA256_RSA2048", key_path=str(key), public_key_metadata_path=None,
        descriptors=entries, chain_partitions_use_ab=None, chain_partitions_do_not_use_ab=chains,
        rollback_index=0, flags=0, rollback_index_location=0, props=None, props_from_file=None,
        kernel_cmdlines=None, setup_rootfs_from_kernel=None, ht_desc_to_setup=None,
        include_descriptors_from_image=None, signing_helper=None, signing_helper_with_files=None,
        release_string=None, append_to_release_string=None, required_libavb_version_minor=3 if chains else 0,
    )


def check_tree(entry, folder):
    if not entry.verify(str(folder), ".img", {}, False, False):
        raise ValueError(f"Data or verity tree failed for {entry.partition_name}")


def prove(project, avbtool, output):
    avb_module = runpy.run_path(str(avbtool))
    avb = avb_module["Avb"]()
    donor = project / "firmware" / "donor-eu203"
    stock_images = project / "stock-vendor-c2" / "partitions"
    stock_folder = project / "firmware" / "stock" / "verified"
    ap, = stock_folder.glob("AP_G998BXXSJHZC2*.tar.md5")
    fixtures = project / "integration-build" / "artifacts"
    sizes = {part: (fixtures / f"{part}.host-fixture.erofs").stat().st_size for part in REBUILT}
    if sum(sizes.values()) > 1_900_000_000:
        raise ValueError("Rebuilt fixture data exceeds the temporary copy budget")
    with tempfile.TemporaryDirectory(prefix="p3s-host-avb-") as scratch_name:
        scratch = Path(scratch_name)
        stock_vbmeta = scratch / "stock-vbmeta-system.img"
        with tarfile.open(ap, mode="r:") as archive:
            with archive.extractfile("vbmeta_system.img.lz4") as member:
                stock_vbmeta.write_bytes(tool("lz4", "-dc", input_data=member.read()))
        _, stock_descs, stock_blob, _ = require_signed(avb_module, avb, stock_vbmeta)
        sources = filtered(avb_module, stock_descs, {"vendor", "odm"})
        source_provenance = {name: "signed Samsung C2 AP vbmeta_system" for name in sources}

        donor_vbmeta = donor / "verification-images" / "vbmeta_system.img"
        _, donor_descs, donor_blob, _ = require_signed(avb_module, avb, donor_vbmeta)
        sources.update(filtered(avb_module, donor_descs, {"product"}))
        source_provenance["product"] = "signed OnePlus EU .203 vbmeta_system"
        (scratch / "product.img").symlink_to(donor / "core-images" / "product.img")
        for part in ("vendor", "odm"):
            (scratch / f"{part}.img").symlink_to(stock_images / f"{part}.img")
        for part in AUXILIARY:
            image = donor / "aux-images" / f"{part}.img"
            _, auxiliary_descs, _, _ = require_signed(avb_module, avb, image)
            sources.update(filtered(avb_module, auxiliary_descs, {part}))
            source_provenance[part] = "signed OnePlus EU .203 auxiliary image footer"
            (scratch / f"{part}.img").symlink_to(image)
        print("Read and verified all signed original descriptor sources.", flush=True)

        for part in REBUILT:
            copied = scratch / f"{part}.img"
            shutil.copyfile(fixtures / f"{part}.host-fixture.erofs", copied)
            tool("python3", avbtool, "add_hashtree_footer", "--image", copied, "--partition_name", part,
                 "--hash_algorithm", "sha256", "--do_not_generate_fec", "--do_not_use_ab")
            _, rebuilt_descriptors, _, _ = parse(avb_module, avb, copied)
            sources.update(filtered(avb_module, rebuilt_descriptors, {part}))
            source_provenance[part] = "new AOSP AVB hashtree from a temporary rebuilt EROFS copy"
        if sum((scratch / f"{part}.img").stat().st_size for part in REBUILT) > 2_000_000_000:
            raise ValueError("The final lab copies exceed the total copy budget")
        print("Finished both rebuilt hashtrees within the copy budget.", flush=True)

        child_key = scratch / "child-rsa.pem"
        root_key = scratch / "root-rsa.pem"
        for key in (child_key, root_key):
            tool("openssl", "genrsa", "-out", key, "2048")
        child_pub = scratch / "child-pub.bin"
        child_pub.write_bytes(avb_module["RSAPublicKey"](str(child_key)).encode())
        child_path = scratch / "vbmeta_system.img"
        child_path.write_bytes(signed_blob(avb, child_key, [sources[part] for part in PARTITIONS]))
        root_path = scratch / "vbmeta.img"
        root_path.write_bytes(signed_blob(avb, root_key, [], [f"vbmeta_system:2:{child_pub}"]))
        _, child_entries, child_blob, _ = require_signed(avb_module, avb, child_path)
        _, root_entries, root_blob, _ = require_signed(avb_module, avb, root_path)
        chain, = root_entries
        if (not isinstance(chain, avb_module["AvbChainPartitionDescriptor"])
                or chain.partition_name != "vbmeta_system" or chain.rollback_index_location != 2
                or chain.flags != 1 or chain.public_key != child_pub.read_bytes()):
            raise ValueError("Incorrect non-A/B child chain descriptor or signing key")
        child = filtered(avb_module, child_entries, PARTITIONS)
        if len(child_entries) != 13 or any(child[name].encode() != sources[name].encode() for name in PARTITIONS):
            raise ValueError("The signed child does not exactly preserve the thirteen descriptors")

        # Prior receipts independently verify all nine unchanged donor payloads. Recheck
        # the two rebuilt and the exact retained Samsung payloads directly here.
        checked = ["system", "system_ext", "odm", "vendor"]
        for part in checked:
            check_tree(child[part], scratch)
        receipt = {
            "scope": "Host-only AVB chain test. Temporary private keys and image copies are destroyed after verification.",
            "bootloader_trust_tested": False,
            "flags": {"vbmeta": 0, "vbmeta_system": 0},
            "root_vbmeta_sha256": digest(root_blob),
            "vbmeta_system_sha256": digest(child_blob),
            "rollback_slot_lab_only": 2,
            "stock_source_vbmeta_sha256": digest(stock_blob),
            "donor_source_vbmeta_sha256": digest(donor_blob),
            "verified_full_hashtree_payloads_in_this_pass": checked,
            "descriptors": {part: {"source": source_provenance[part],
                                   "sha256": digest(child[part].encode()),
                                   "root_digest": child[part].root_digest.hex(),
                                   "image_data_bytes": child[part].image_size,
                                   "logical_bytes_with_footer": (scratch / f"{part}.img").stat().st_size}
                            for part in PARTITIONS},
        }
        output.write_text(json.dumps(receipt, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("avbtool", type=Path)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    prove(args.project.resolve(), args.avbtool.resolve(), args.receipt)


if __name__ == "__main__":
    main()
