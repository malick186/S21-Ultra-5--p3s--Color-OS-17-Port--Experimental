#!/usr/bin/env python3
"""Disable the unsupported LE Audio unicast profile in the exact RC9 image."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
SOURCE = "37005e123f71db4b11c623af46c013854b22a98b749e40719e5b85746ac0a07c"
ODM = "196b12b383e4e1c53cb73f807b039e70a3a63248cb00c26fd7f2f9902ee62f5b"
PROP_SHA = "0b200a36b36e49c0ba9e8c667db08e63a77b0b43eb1531c006e230114f552267"
PROP = b"bluetooth.profile.bap.unicast.client.enabled"
EXTENT = (0, 0, 9294, 9294, 4096, 8192, 4096)
CORE_BYTES = 2_864_775_168
BLOCK = 4096
MOUNTS = "my_product|tmp/my_product|mnt/my_product"


def disable_unicast(original):
    lines = original.splitlines(keepends=True)
    index, = [i for i, line in enumerate(lines) if line.startswith(PROP + b"=")]
    if (lines[index] != PROP + b"=true\n" or lines[0] != b"# build prop start\n"
            or sha256(original).hexdigest() != PROP_SHA):
        raise ValueError("Expected the exact RC9 Bluetooth profile default")
    revised = lines.copy()
    revised[index] = PROP + b"=false\n"
    # Shorten the banner by one byte to keep the EROFS inode and extent size.
    revised[0] = b"# build prop info\n"
    data = b"".join(revised)
    if len(data) != len(original) or revised[1:index] != lines[1:index] or revised[index + 1:] != lines[index + 1:]:
        raise ValueError("The Bluetooth edit changed an unrelated build property")
    return data


def avb_records(module, image):
    with image.open("rb") as stream:
        stream.seek(-64, 2)
        footer_data = stream.read(64)
        footer = module["AvbFooter"](footer_data)
        if (footer.original_image_size != CORE_BYTES or footer.vbmeta_size != 2304
                or not CORE_BYTES < footer.vbmeta_offset < image.stat().st_size - 4096):
            raise ValueError("Unexpected My Product AVB geometry")
        stream.seek(footer.vbmeta_offset)
        metadata = stream.read(footer.vbmeta_size)
    header = module["AvbVBMetaHeader"](metadata[:256])
    if not module["verify_vbmeta_signature"](header, metadata):
        raise ValueError("Invalid My Product VBMeta signature")
    auxiliary = header.SIZE + header.authentication_data_block_size
    start = auxiliary + header.descriptors_offset
    tree, *properties = module["parse_descriptors"](metadata[start:start + header.descriptors_size])
    if (not isinstance(tree, module["AvbHashtreeDescriptor"]) or tree.partition_name != "my_product"
            or tree.image_size != CORE_BYTES or tree.hash_algorithm != "sha256" or tree.fec_num_roots
            or any(not isinstance(item, module["AvbPropertyDescriptor"]) for item in properties)):
        raise ValueError("Unexpected My Product AVB descriptors")
    key_start = auxiliary + header.public_key_offset
    key = metadata[key_start:key_start + header.public_key_size]
    header_values = (header.algorithm_type, header.flags, header.rollback_index, header.rollback_index_location)
    return (footer_data, header_values, key), tree, [item.encode() for item in properties]


def build(source, updater, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose an unused output directory with an existing parent")
    camera = runpy.run_path(str(HERE / "stage-rc9-camera-photo-my-product.py"))
    tools = runpy.run_path(str(HERE / "stage-rc7-system.py"))
    latest = runpy.run_path(str(HERE / "package-rc9-native-camera-fmq.py"))
    profile = latest["STAGE"]["PROFILES"]
    companions = {name: digest for name, digest in latest["COMPANIONS"].items() if name != "my_product"}
    companions["odm"] = ODM
    replace = runpy.run_path(str(HERE / "stage-sdk-full-system.py"))["replace_cluster"]
    common = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    size = camera["IMAGE_BYTES"]
    read, digest, erofs, avb = (tools[name] for name in ("read", "hash_file", "EROFS", "AVB"))
    if source.stat().st_size != size or digest(source) != SOURCE:
        raise ValueError("Expected the measured My Product image from the phone")
    module = runpy.run_path(str(avb))
    key = HERE.parent / "owner-signing/child.pem"
    old_geometry, old_tree, old_properties = avb_records(module, source)
    if sha256(old_geometry[2]).hexdigest() != camera["OWNER_CHILD"] or (
            module["RSAPublicKey"](str(key)).encode() != old_geometry[2]):
        raise ValueError("The My Product AVB signer changed")
    dump = erofs / "dump.erofs"
    prop_path = "--path=/build.prop"
    sdk_path = f"--path=/{camera['TARGET']}"
    layout = read(dump, "-e", prop_path, source)
    if [tuple(map(int, row)) for row in tools["EXTENTS"].findall(layout)] != [EXTENT]:
        raise ValueError("The donor build.prop extent differs")
    original = read(dump, "--cat", prop_path, source)
    revised = disable_unicast(original)

    with tempfile.TemporaryDirectory(prefix="rc9-bluetooth-unicast-", dir=output.parent) as directory:
        staged = Path(directory) / "verified"
        staged.mkdir()
        image = staged / "my_product.img"
        shutil.copyfile(source, image)
        replace(source, image, original, revised, EXTENT)
        if (read(dump, "-e", prop_path, image) != layout or read(dump, "--cat", prop_path, image) != revised
                or sha256(read(dump, "--cat", sdk_path, image)).hexdigest() != camera["ERROR_ORIGIN_JAR"]):
            raise ValueError("The property edit or retained Camera SDK did not verify")

        args = [sys.executable, avb, "add_hashtree_footer", "--image", image, "--partition_name", "my_product",
                "--partition_size", str(size), "--hash_algorithm", "sha256", "--algorithm", "SHA256_RSA4096",
                "--key", key, "--salt", old_tree.salt.hex(), "--do_not_generate_fec"]
        for name, value in camera["PROPERTIES"].items():
            args += ["--prop", f"{name}:{value}"]
        subprocess.run(args, check=True, env=dict(os.environ, PATH=f"{erofs}{os.pathsep}{os.environ['PATH']}"))
        geometry, tree, properties = avb_records(module, image)
        if (geometry != old_geometry or properties != old_properties or image.stat().st_size != size
                or tree.root_digest == old_tree.root_digest):
            raise ValueError("The My Product signing metadata changed outside the hashtree root")
        tree.root_digest = old_tree.root_digest
        if tree.encode() != old_tree.encode():
            raise ValueError("The My Product hashtree layout changed")
        read(sys.executable, avb, "verify_image", "--image", image, "--key", key)
        read(erofs / "fsck.erofs", "--extract", image)
        target = digest(image)

        def verify_ranges(ranges, _positions, block):
            changed_core = {i for start, end in ranges for i in range(start, min(end, CORE_BYTES // BLOCK))}
            if block != BLOCK or changed_core != {EXTENT[4] // BLOCK}:
                raise ValueError("The filesystem transfer extends beyond the one audited build.prop block")

        common["build_pair"](
            updater, source, image, staged, partition="my_product", label="bluetooth-unicast", mount_pattern=MOUNTS,
            expected_hashes=(SOURCE, target), image_bytes=size, validate_delta=verify_ranges,
            guard_factory=lambda before, after: profile["guard"](
                before, after, size, companions, partition="my_product", mount_pattern=MOUNTS,
                description="RC9 Bluetooth LE Audio unicast", physical_companions=latest["PHYSICAL_COMPANIONS"]),
            companion_hashes=companions, include_preflight=True, reproducible=True,
        )
        (staged / "my_product-receipt.json").write_text(json.dumps({
            "model": "SM-G998B", "only_write": "my_product", "source_sha256": SOURCE,
            "target_sha256": target, "changed_file": "/my_product/build.prop",
            "property": PROP.decode(), "from": True, "to": False, "filesystem_blocks_changed": [1],
            "enforcing_policy_changed": False, "standalone_owner_avb_verified": True,
        }, indent=2) + "\n")
        staged.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("source", "updater", "output"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    build(**vars(parser.parse_args()))
