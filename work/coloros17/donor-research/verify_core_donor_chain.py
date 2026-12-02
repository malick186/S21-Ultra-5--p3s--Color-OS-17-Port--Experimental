"""Verify the OTA-pinned donor vbmeta chain and match its signed core descriptors."""

import argparse
import hashlib
import json
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path


SOURCE = Path(__file__).resolve().parent
DONOR = SOURCE.parent / "firmware" / "donor-eu203"
CHAIN = ("vbmeta_system", "vbmeta_vendor")
CORE = ("system", "system_ext", "product")


def load_avbtool(path):
    loader = SourceFileLoader("donor_avbtool", str(path))
    spec = spec_from_loader(loader.name, loader)
    module = module_from_spec(spec)
    loader.exec_module(module)
    return module


def metadata(avbtool, image_path):
    avb = avbtool.Avb()
    image = avbtool.ImageHandler(str(image_path), read_only=True)
    footer, header, descriptors, _ = avb._parse_image(image)
    return footer, header, descriptors, avb._load_vbmeta_blob(image)


def describe_signed_image(avbtool, version_dir, record):
    name = record["name"]
    image = version_dir / f"{name}.img"
    raw = image.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) != record["image_bytes"] or digest != record["sha256"]:
        raise ValueError(f"{name} differs from the pinned OTA release")

    footer, header, descriptors, blob = metadata(avbtool, image)
    algorithm, _ = avbtool.lookup_algorithm_by_type(header.algorithm_type)
    if footer or algorithm == "NONE" or not avbtool.verify_vbmeta_signature(header, blob):
        raise ValueError(f"{name} is missing its expected standalone valid signature")
    key_offset = header.SIZE + header.authentication_data_block_size + header.public_key_offset
    key = bytes(blob[key_offset:key_offset + header.public_key_size])
    if not key:
        raise ValueError(f"{name} is missing its embedded public key")
    report = {
        "partition": name,
        "sha256": digest,
        "algorithm": algorithm,
        "key_sha256": hashlib.sha256(key).hexdigest(),
        "rollback_index": header.rollback_index,
        "flags": header.flags,
        "signature_verified": True,
    }
    return key, descriptors, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("avbtool", type=Path, help="path to the local AOSP avbtool Python executable")
    args = parser.parse_args()
    avbtool = load_avbtool(args.avbtool)
    pinned = json.loads((SOURCE / "eu-donor-range-manifest.json").read_text(encoding="utf-8"))
    partitions = {row["name"]: row for row in pinned["partitions"]}
    version_dir = DONOR / "verification-images"
    signed = {
        name: describe_signed_image(avbtool, version_dir, partitions[name])
        for name in ("vbmeta", *CHAIN)
    }
    _, top_descriptors, _ = signed["vbmeta"]
    for name in CHAIN:
        key, _, report = signed[name]
        matching = [row for row in top_descriptors if isinstance(row, avbtool.AvbChainPartitionDescriptor)
                    and row.partition_name == name]
        if len(matching) != 1 or key != matching[0].public_key:
            raise ValueError(f"{name} does not match its top-level chain key")
        report["top_level_chain_key_matches"] = True
        report["top_level_chain_rollback_index_location"] = matching[0].rollback_index_location

    _, system_descriptors, _ = signed["vbmeta_system"]
    core = []
    for name in CORE:
        signed_desc = [row for row in system_descriptors if isinstance(row, avbtool.AvbHashtreeDescriptor)
                       and row.partition_name == name]
        image = DONOR / "core-images" / f"{name}.img"
        footer, header, descriptors, _ = metadata(avbtool, image)
        embedded_desc = [row for row in descriptors if isinstance(row, avbtool.AvbHashtreeDescriptor)
                         and row.partition_name == name]
        if (not footer or len(signed_desc) != 1 or len(embedded_desc) != 1
                or signed_desc[0].encode() != embedded_desc[0].encode()):
            raise ValueError(f"{name} footer descriptor differs from signed vbmeta_system")
        core.append({
            "partition": name,
            "signed_descriptor_container": "vbmeta_system",
            "footer_algorithm": avbtool.lookup_algorithm_by_type(header.algorithm_type)[0],
            "hashtree_algorithm": signed_desc[0].hash_algorithm,
            "hashtree_root_digest": bytes(signed_desc[0].root_digest).hex(),
            "signed_and_footer_descriptors_match": True,
        })
    report = {
        "version": pinned["version"],
        "trust_anchor": "Top-level vbmeta from the pinned donor OTA manifest",
        "signed_vbmeta": [row for _, _, row in signed.values()],
        "core_hashtrees": core,
    }
    report_path = version_dir / "verified-donor-chain.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Verified three donor vbmeta signatures, two chain key matches, and three signed core hashtree descriptors.")


if __name__ == "__main__":
    main()
