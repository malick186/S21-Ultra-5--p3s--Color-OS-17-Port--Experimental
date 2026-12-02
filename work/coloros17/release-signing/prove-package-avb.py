#!/usr/bin/env python3
"""Check a complete p3s AVB descriptor hierarchy in disposable host storage."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import tarfile
import tempfile
from zipfile import ZipFile


BOOT = ("boot", "vendor_boot")
REBUILT = ("system", "system_ext")
STOCK_CHAINS = ("recovery", "dtbo", "prism", "optics")
STOCK_HASHES = ("bootloader", "harx", "keystorage", "ldfw", "tzsw")


def sign(avb, key, descriptors, required_minor):
    return avb._generate_vbmeta_blob(
        algorithm_name="SHA256_RSA4096", key_path=str(key), public_key_metadata_path=None,
        descriptors=descriptors, chain_partitions_use_ab=None, chain_partitions_do_not_use_ab=None,
        rollback_index=0, flags=0, rollback_index_location=0, props=None, props_from_file=None,
        kernel_cmdlines=None, setup_rootfs_from_kernel=None, ht_desc_to_setup=None,
        include_descriptors_from_image=None, signing_helper=None, signing_helper_with_files=None,
        release_string=None, append_to_release_string=None, required_libavb_version_minor=required_minor,
    )


def one_descriptor(rows, name, cls):
    selected, = (row for row in rows if isinstance(row, cls) and row.partition_name == name)
    return selected


def read_stock_member(archive, partition, tool):
    with archive.extractfile(f"{partition}.img.lz4") as source:
        return tool("lz4", "-dc", input_data=source.read())


def prepare_boot(module, fixtures, limits, temporary):
    descriptors = []
    inputs = {}
    for partition in BOOT:
        source = fixtures / f"{partition}.host-fixture"
        size = source.stat().st_size
        if size > limits[partition]:
            raise ValueError(f"Candidate {partition} image exceeds the measured PIT partition")
        descriptor = module["AvbHashDescriptor"]()
        descriptor.partition_name = partition
        descriptor.hash_algorithm = "sha256"
        descriptor.image_size = size
        descriptor.salt = os.urandom(32)
        digest = hashlib.sha256(descriptor.salt)
        raw = hashlib.sha256()
        with source.open("rb") as file:
            while block := file.read(1 << 20):
                digest.update(block)
                raw.update(block)
        descriptor.digest = digest.digest()
        (temporary / f"{partition}.img").symlink_to(source)
        if not descriptor.verify(str(temporary), ".img", {}, False, False):
            raise ValueError(f"Failed to independently verify {partition} hash descriptor")
        inputs[partition] = {"image_bytes": size, "PIT_capacity_bytes": limits[partition],
                             "raw_sha256": raw.hexdigest(), "signed_hash": descriptor.digest.hex()}
        descriptors.append(descriptor)
    return descriptors, inputs


def prove(project, avbtool, prior_zip, trust_profile, output):
    helpers = runpy.run_path(str(project / "release-signing" / "inspect-trust.py"))
    overlay = runpy.run_path(str(project / "overlay-build" / "prove-avb-chain.py"))
    module = runpy.run_path(str(avbtool))
    avb = module["Avb"]()
    signed = overlay["require_signed"]
    parse = overlay["parse"]
    sha = overlay["digest"]
    tool = helpers["tool"]
    donor = project / "firmware" / "donor-eu203"
    ap, = (project / "firmware" / "stock" / "verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    fixtures = project / "integration-build" / "artifacts"
    trust = json.loads(trust_profile.read_text())
    limits = trust["selected_partition_bytes"]
    if sum((fixtures / f"{part}.host-fixture.erofs").stat().st_size for part in REBUILT) > 1_900_000_000:
        raise ValueError("The two rebuilt logical fixtures exceed the scratch limit")

    with tempfile.TemporaryDirectory(prefix="p3s-package-avb-") as temporary:
        scratch = Path(temporary)
        c2 = {}
        c2_data = {}
        with tarfile.open(ap, mode="r:") as samsung:
            for part in ("vbmeta", "vbmeta_system", "dtbo", "recovery"):
                file = scratch / f"stock-{part}.img"
                payload = read_stock_member(samsung, part, tool)
                file.write_bytes(payload)
                c2[part] = signed(module, avb, file)
                c2_data[part] = {"bytes": len(payload), "sha256": sha(payload)}
        with ZipFile(prior_zip) as old:
            prior_dtbo = sha(old.read("dtbo.img"))

        c2_top, stock_top_descriptors, _, _ = c2["vbmeta"]
        preserved_chains = [one_descriptor(stock_top_descriptors, name, module["AvbChainPartitionDescriptor"])
                            for name in STOCK_CHAINS]
        preserved_hashes = [one_descriptor(stock_top_descriptors, name, module["AvbHashDescriptor"])
                            for name in STOCK_HASHES]
        minimum_child = c2["vbmeta_system"][0].required_libavb_version_minor
        for desc in preserved_chains:
            if desc.partition_name not in ("recovery", "dtbo"):
                continue
            header, _, signed_blob, _ = c2[desc.partition_name]
            public_key_offset = header.SIZE + header.authentication_data_block_size + header.public_key_offset
            child_key = signed_blob[public_key_offset:public_key_offset + header.public_key_size]
            if child_key != desc.public_key:
                raise ValueError(f"Samsung C2 {desc.partition_name} signer differs from stock chain descriptor")
            c2_data[desc.partition_name]["stock_chain_key_match_verified"] = True
        print("Verified stock top/child and stock recovery/DTBO chain members.", flush=True)

        logical = overlay["filtered"](module, c2["vbmeta_system"][1], {"vendor", "odm"})
        system_vbmeta = donor / "verification-images" / "vbmeta_system.img"
        header, descriptors, _, _ = signed(module, avb, system_vbmeta)
        minimum_child = max(minimum_child, header.required_libavb_version_minor)
        logical.update(overlay["filtered"](module, descriptors, {"product"}))
        for name in overlay["AUXILIARY"]:
            file = donor / "aux-images" / f"{name}.img"
            header, descriptors, _, _ = signed(module, avb, file)
            minimum_child = max(minimum_child, header.required_libavb_version_minor)
            logical.update(overlay["filtered"](module, descriptors, {name}))
        for part in REBUILT:
            local = scratch / f"{part}.img"
            shutil.copyfile(fixtures / f"{part}.host-fixture.erofs", local)
            tool("python3", avbtool, "add_hashtree_footer", "--image", local, "--partition_name", part,
                 "--hash_algorithm", "sha256", "--do_not_generate_fec")
            header, descriptors, _, _ = parse(module, avb, local)
            minimum_child = max(minimum_child, header.required_libavb_version_minor)
            logical.update(overlay["filtered"](module, descriptors, {part}))
        boot_rows, boot_receipts = prepare_boot(module, fixtures, limits, scratch)
        print("Prepared signed-image hashes for the exact rebuilt fixture inputs.", flush=True)

        keys = {name: scratch / f"{name}.pem" for name in ("top", "child")}
        for private in keys.values():
            tool("openssl", "genrsa", "-out", private, "4096")
        signed_child = scratch / "vbmeta_system.img"
        signed_child.write_bytes(sign(avb, keys["child"], list(logical.values()), minimum_child))
        child_key = module["RSAPublicKey"](str(keys["child"])).encode()
        used_rollback_slots = {row.rollback_index_location for row in preserved_chains}
        lab_slot = 2
        if lab_slot in used_rollback_slots:
            raise ValueError("Proposed lab slot overlaps a preserved Samsung chain")
        link = module["AvbChainPartitionDescriptor"]()
        link.partition_name = "vbmeta_system"
        link.rollback_index_location = lab_slot
        link.public_key = child_key
        # The non-A/B p3s already has an empty slot suffix. Keep the original AVB v1.0
        # chain format instead of requiring the later independent non-A/B flag.
        preserved = [*preserved_chains, *preserved_hashes]
        generated = [*boot_rows, link]
        top_path = scratch / "vbmeta.img"
        top_path.write_bytes(sign(avb, keys["top"], [*preserved, *generated],
                                  c2_top.required_libavb_version_minor))
        if top_path.stat().st_size > limits["vbmeta"] or signed_child.stat().st_size > limits["vbmeta_system"]:
            raise ValueError("A signed AVB table exceeds its measured PIT allocation")

        root_header, root, root_blob, _ = signed(module, avb, top_path)
        child_header, child, child_blob, _ = signed(module, avb, signed_child)
        if sorted(row.encode() for row in root) != sorted(row.encode() for row in preserved + generated):
            raise ValueError("Signed top-level descriptor mismatch")
        if sorted(row.encode() for row in child) != sorted(row.encode() for row in logical.values()):
            raise ValueError("Signed logical child descriptor mismatch")
        embedded_offset = child_header.SIZE + child_header.authentication_data_block_size + child_header.public_key_offset
        if child_key != child_blob[embedded_offset:embedded_offset + child_header.public_key_size]:
            raise ValueError("Signed child key differs from the signed root chain key")
        for part in REBUILT:
            overlay["check_tree"](logical[part], scratch)
        result = {
            "scope": "Host-only verification. Lab keys and generated images are removed. No hardware trust is asserted.",
            "host_trust_only": True,
            "required_target_trust_established": False,
            "vbmeta": {"sha256": sha(root_blob), "bytes": len(root_blob), "flags": root_header.flags,
                       "algorithm": "SHA256_RSA4096", "preserved_stock_chain_slots": {
                           row.partition_name: row.rollback_index_location for row in preserved_chains},
                       "preserved_stock_hash_names": list(STOCK_HASHES),
                       "new_boot_hashes": boot_receipts},
            "vbmeta_system": {"sha256": sha(child_blob), "bytes": len(child_blob), "flags": child_header.flags,
                              "algorithm": "SHA256_RSA4096", "lab_only_rollback_slot": lab_slot,
                              "hashtree_partitions": sorted(logical),
                              "rebuilt_partition_bytes": {
                                  part: (scratch / f"{part}.img").stat().st_size for part in REBUILT}},
            "exact_c2_raw_source": c2_data,
            "prior_rom_dtbo_sha256": prior_dtbo,
            "prior_rom_dtbo_is_exact_stock": prior_dtbo == c2_data["dtbo"]["sha256"],
            "recomputed_this_run": list(BOOT + REBUILT),
            "physical_payload_scope": {
                "checked_against_exact_stock_child_key": ["recovery", "dtbo"],
                "original_descriptors_preserved_without_rewriting": list(STOCK_CHAINS + STOCK_HASHES)},
        }
        output.write_text(json.dumps(result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("avbtool", type=Path)
    parser.add_argument("prior_zip", type=Path)
    parser.add_argument("trust_profile", type=Path)
    parser.add_argument("output_receipt", type=Path)
    args = parser.parse_args()
    prove(args.project.resolve(), args.avbtool.resolve(), args.prior_zip, args.trust_profile, args.output_receipt)


if __name__ == "__main__":
    main()
