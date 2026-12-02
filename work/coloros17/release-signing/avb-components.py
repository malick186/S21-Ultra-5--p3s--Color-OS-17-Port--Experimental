#!/usr/bin/env python3
"""Build owner-signed AVB metadata from exact p3s partition replacement bytes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import tarfile


BLOCK = 4096
MUTABLE = ("system", "system_ext", "vendor", "odm")
UNCHANGED = ("product", "my_product", "my_engineering", "my_carrier", "my_region",
             "my_heytap", "my_stock", "my_bigball", "my_manifest")
CHAINED_STOCK = ("recovery", "dtbo", "prism", "optics")
HASHED_STOCK = ("bootloader", "harx", "keystorage", "ldfw", "tzsw")


def make_vbmeta(avb, descriptors, algorithm, key=None, rollback=0, minor=0):
    return avb._generate_vbmeta_blob(
        algorithm_name=algorithm, key_path=str(key) if key else None,
        public_key_metadata_path=None, descriptors=descriptors, chain_partitions_use_ab=None,
        chain_partitions_do_not_use_ab=None, rollback_index=rollback, flags=0,
        rollback_index_location=0, props=None, props_from_file=None, kernel_cmdlines=None,
        setup_rootfs_from_kernel=None, ht_desc_to_setup=None, include_descriptors_from_image=None,
        signing_helper=None, signing_helper_with_files=None, release_string=None,
        append_to_release_string=None, required_libavb_version_minor=minor,
    )


def align(data):
    return data + b"\0" * ((-len(data)) % BLOCK)


def make_hashtree_tail(module, avb, source, partition, salt):
    image = module["ImageHandler"](str(source), read_only=True)
    if image.is_sparse:
        raise ValueError(f"{partition} must be a raw, block-aligned partition image")
    size = image.image_size
    image.seek(size - module["AvbFooter"].SIZE)
    footer = image.read(module["AvbFooter"].SIZE)
    if footer[:4] == b"AVBf":
        size = module["AvbFooter"](footer).original_image_size
    if size < BLOCK or size % BLOCK:
        raise ValueError(f"{partition}: the original filesystem is not 4 KiB-aligned")
    offsets, tree_size = module["calc_hash_level_offsets"](size, BLOCK, 32)
    with source.open("rb", buffering=1 << 20) as raw:
        root, raw_tree = module["generate_hash_tree"](raw, size, BLOCK, "sha256", salt, 0, offsets, tree_size)
    tree = align(raw_tree)
    descriptor = module["AvbHashtreeDescriptor"]()
    descriptor.dm_verity_version = 1
    descriptor.image_size = size
    descriptor.tree_offset = size
    descriptor.tree_size = tree_size
    descriptor.data_block_size = BLOCK
    descriptor.hash_block_size = BLOCK
    descriptor.partition_name = partition
    descriptor.hash_algorithm = "sha256"
    descriptor.salt = salt
    descriptor.root_digest = root
    embedded = make_vbmeta(avb, [descriptor], "NONE")
    footer = module["AvbFooter"]()
    footer.original_image_size = size
    footer.vbmeta_offset = size + len(tree)
    footer.vbmeta_size = len(embedded)
    tail = tree + align(embedded) + footer.encode().rjust(BLOCK, b"\0")
    return descriptor, size, tail


def segment(path, count=None):
    path = path.resolve()
    if count is None:
        count = path.stat().st_size
    digest = hashlib.sha256()
    with path.open("rb") as file:
        left = count
        while left:
            data = file.read(min(left, 1 << 20))
            if not data:
                raise ValueError(f"Short partition data while hashing {path.name}")
            digest.update(data)
            left -= len(data)
    return {"path": str(path), "bytes": count, "sha256": digest.hexdigest()}


def owner_recovery_chain(module, avb, signed, old_descriptors, bootstrap, top_key):
    """Carry the exact owner-recovery chain from the verified bootstrap stage."""
    path = Path(bootstrap["vbmeta"])
    receipt = json.loads(Path(bootstrap["receipt"]).read_text(encoding="utf-8-sig"))
    if (receipt["target_model"], receipt["target_stock_build"], receipt["top_flags"]) != (
        "SM-G998B", "G998BXXSJHZC2", 0,
    ):
        raise ValueError("The owner recovery bootstrap belongs to a different hardware base")
    if hashlib.sha256(path.read_bytes()).hexdigest() != receipt["root_vbmeta_sha256"]:
        raise ValueError("The owner recovery bootstrap VBMeta changed")
    header, observed, blob, _ = signed(module, avb, path)
    offset = header.SIZE + header.authentication_data_block_size + header.public_key_offset
    staged_root_key = blob[offset:offset + header.public_key_size]
    active_top_key = module["RSAPublicKey"](str(top_key)).encode()
    if staged_root_key != active_top_key or hashlib.sha256(staged_root_key).hexdigest() != receipt["root_public_key_sha256"]:
        raise ValueError("The ROM top signer differs from the owner recovery bootstrap signer")
    index, = (i for i, row in enumerate(old_descriptors)
              if isinstance(row, module["AvbChainPartitionDescriptor"]) and row.partition_name == "recovery")
    if len(observed) != len(old_descriptors):
        raise ValueError("The owner bootstrap descriptor count differs from stock")
    for i, (before, after) in enumerate(zip(old_descriptors, observed, strict=True)):
        if i != index and before.encode() != after.encode():
            raise ValueError("The owner bootstrap changed an unrelated OEM descriptor")
    result = observed[index]
    original = old_descriptors[index]
    if (not isinstance(result, module["AvbChainPartitionDescriptor"])
            or result.partition_name != original.partition_name or result.flags != original.flags
            or result.rollback_index_location != original.rollback_index_location
            or result.rollback_index_location != receipt["recovery_child_rollback_location"]
            or hashlib.sha256(result.public_key).hexdigest() != receipt["recovery_public_key_sha256"]
            or hashlib.sha256(result.encode()).hexdigest() != receipt["replacement_recovery_chain_descriptor_sha256"]):
        raise ValueError("The owner recovery descriptor differs from the bound slot-6 chain")
    return result


def stage(project, config, keys, avbtool, output):
    helpers = runpy.run_path(str(project / "release-signing" / "inspect-trust.py"))
    proof = runpy.run_path(str(project / "overlay-build" / "prove-avb-chain.py"))
    module = runpy.run_path(str(avbtool))
    avb = module["Avb"]()
    trust = json.loads((project / "release-signing" / "trust-evidence.json").read_text())
    limits = trust["selected_partition_bytes"]
    tool = helpers["tool"]
    signed = proof["require_signed"]
    select = proof["filtered"]
    donor = project / "firmware" / "donor-eu203"
    stock_ap, = (project / "firmware" / "stock" / "verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    if set(config["mutable_partitions"]) != set(MUTABLE) or set(config["boot"]) != {"boot", "vendor_boot"}:
        raise ValueError("Expected exactly the four mutable logical and two rebuilt boot partitions")
    physical = {}
    boot_descriptors = []
    output.mkdir()
    with tarfile.open(stock_ap, mode="r:") as archive:
        with archive.extractfile("vbmeta.img.lz4") as entry:
            stock = output / "source-c2-vbmeta.img"
            stock.write_bytes(tool("lz4", "-dc", input_data=entry.read()))
    stock_header, oem, _, _ = signed(module, avb, stock)
    stock.unlink()
    expected_oem = set(CHAINED_STOCK + HASHED_STOCK)
    keep = [item for item in oem if getattr(item, "partition_name", None) in expected_oem]
    if {item.partition_name for item in keep} != expected_oem:
        raise ValueError("The stock C2 hardware descriptors are incomplete")
    bootstrap = config.get("owner_recovery_bootstrap")
    if bootstrap:
        owner = owner_recovery_chain(module, avb, signed, oem, bootstrap, keys["top"])
        keep = [owner if row.partition_name == "recovery" else row for row in keep]

    for name, source in config["boot"].items():
        image = segment(Path(source))
        if image["bytes"] > limits[name]:
            raise ValueError(f"{name} exceeds the measured PIT capacity")
        row = module["AvbHashDescriptor"]()
        row.partition_name = name
        row.hash_algorithm = "sha256"
        row.image_size = image["bytes"]
        row.salt = os.urandom(32)
        with Path(source).open("rb") as file:
            data = file.read()
        if hashlib.sha256(data).hexdigest() != image["sha256"]:
            raise ValueError(f"{name} fixture changed while signing")
        row.digest = hashlib.sha256(row.salt + data).digest()
        boot_descriptors.append(row)
        physical[name] = image

    logical = {}
    descriptors = {}
    minor = 0
    core_digests = {row["name"]: row["sha256"] for row in
                    json.loads((donor / "verified-core-images.json").read_text())}
    auxiliary_digests = {row["partition"]: row["partition_sha256"] for row in
                         json.loads((donor / "aux-avb-verification.json").read_text())["records"]}
    for name in UNCHANGED:
        if name == "product":
            path = donor / "core-images" / "product.img"
            metadata = donor / "verification-images" / "vbmeta_system.img"
        else:
            path = donor / "aux-images" / f"{name}.img"
            metadata = path
        header, records, _, _ = signed(module, avb, metadata)
        minor = max(minor, header.required_libavb_version_minor)
        descriptors.update(select(module, records, {name}))
        source = segment(path)
        expected = core_digests[name] if name == "product" else auxiliary_digests[name]
        if source["sha256"] != expected:
            raise ValueError(f"The retained original donor partition {name} changed")
        logical[name] = [source]
        print(f"Verified immutable donor input {name}.", flush=True)
    for name in MUTABLE:
        path = Path(config["mutable_partitions"][name])
        descriptor, size, footer = make_hashtree_tail(module, avb, path, name, os.urandom(32))
        footer_path = output / f"{name}.avb-tail"
        footer_path.write_bytes(footer)
        logical[name] = [segment(path, size), segment(footer_path)]
        descriptors[name] = descriptor
        print(f"Generated AVB hashtree for rebuilt {name}.", flush=True)

    dtbo = config["dtbo"]
    if dtbo["mode"] == "matched-owner":
        source = Path(dtbo["path"])
        pair = json.loads(Path(dtbo["pairing_receipt"]).read_text(encoding="utf-8-sig"))
        if pair["paired_boot_sha256"] != physical["boot"]["sha256"]:
            raise ValueError("The chosen DTBO pairing evidence describes a different boot image")
        if not pair["other_table_bytes_preserved"] or segment(source)["sha256"] != pair["candidate_dtbo_unsigned_sha256"]:
            raise ValueError("The exact paired DTBO table changed since source verification")
        local = output / "dtbo.img"
        shutil.copyfile(source, local)
        tool("python3", avbtool, "add_hash_footer", "--image", local, "--partition_name", "dtbo",
             "--partition_size", limits["dtbo"], "--algorithm", "SHA256_RSA4096",
             "--key", keys["child"], "--hash_algorithm", "sha256",
             "--rollback_index", config["rollback_indices"]["dtbo"])
        signed(module, avb, local)
        physical["dtbo"] = segment(local)
        match, = (item for item in keep if item.partition_name == "dtbo")
        match.public_key = module["RSAPublicKey"](str(keys["child"])).encode()
    elif dtbo["mode"] != "exact-c2-stock-retained":
        raise ValueError("Specify explicit stock DTBO retention or a matched owner-signed DTBO")

    child_key = module["RSAPublicKey"](str(keys["child"])).encode()
    link = module["AvbChainPartitionDescriptor"]()
    link.partition_name = "vbmeta_system"
    link.rollback_index_location = config["vbmeta_system_rollback_location"]
    if link.rollback_index_location < 1 or link.rollback_index_location in {
        item.rollback_index_location for item in keep if isinstance(item, module["AvbChainPartitionDescriptor"])
    }:
        raise ValueError("The logical-child rollback slot collides with an original C2 slot")
    link.public_key = child_key
    metadata = {
        "vbmeta_system": make_vbmeta(avb, list(descriptors.values()), "SHA256_RSA4096",
                                     keys["child"], config["rollback_indices"]["vbmeta_system"], minor),
        "vbmeta": make_vbmeta(avb, keep + boot_descriptors + [link], "SHA256_RSA4096",
                              keys["top"], config["rollback_indices"]["vbmeta"], stock_header.required_libavb_version_minor),
    }
    for name, data in metadata.items():
        if len(data) > limits[name]:
            raise ValueError(f"Signed {name} exceeds the measured PIT allocation")
        path = output / f"{name}.img"
        path.write_bytes(data.ljust(limits[name], b"\0"))
        signed(module, avb, path)
        physical[name] = segment(path)
    root_key = module["RSAPublicKey"](str(keys["top"])).encode()
    result = {"model": "SM-G998B", "samsung_build": "G998BXXSJHZC2", "scope": "AVB components only",
              "host_signing_is_device_trust": False, "avb_flags": 0,
              "top_public_key_sha256": hashlib.sha256(root_key).hexdigest(),
              "child_public_key_sha256": hashlib.sha256(child_key).hexdigest(),
              "dynamic_inputs": logical, "physical_inputs": physical, "dtbo_selection": dtbo["mode"],
              "recovery_chain_source": "signed owner bootstrap plan" if bootstrap else "stock C2"}
    if bootstrap:
        recovery_receipt = json.loads(Path(bootstrap["receipt"]).read_text(encoding="utf-8-sig"))
        result["expected_bootstrap"] = {
            "recovery": {"bytes": recovery_receipt["recovery_partition_bytes"],
                         "sha256": recovery_receipt["recovery_sha256"]},
            "vbmeta": {"bytes": recovery_receipt["root_vbmeta_bytes"],
                       "sha256": recovery_receipt["root_vbmeta_sha256"]},
        }
    (output / "package-source-plan.json").write_text(json.dumps(result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("config", type=Path)
    parser.add_argument("avbtool", type=Path)
    parser.add_argument("top_key", type=Path)
    parser.add_argument("child_key", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8-sig"))
    stage(args.project.resolve(), config, {"top": args.top_key, "child": args.child_key},
          args.avbtool.resolve(), args.output)


if __name__ == "__main__":
    main()
