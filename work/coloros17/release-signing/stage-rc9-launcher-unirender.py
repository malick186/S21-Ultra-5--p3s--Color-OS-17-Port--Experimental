#!/usr/bin/env python3
"""Stage the launcher-only UniRender correction in the exact RC9 my_product image."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
PARTITION = "my_product"
IMAGE_BYTES = 2_890_846_208
CORE_BYTES = 2_859_425_792
SOURCE_SHA = "f0933003915fe7d0e07c29e331e47fd117800a262aab65aded5f5b0d51c8e91d"
SOURCE_XML_SHA = "96c369a48a5240781ef2345398a5414e85d8ff9a97b3d8a0a9dcaca5c2cdda3e"
OWNER_CHILD_SHA = "c45125729cbd260e694dfd96badf97d0125e968b22cfd2bc3b95e40e6400d1e0"
XML_PATH = "/etc/sys_global_uni_render_list.xml"
XML_EXTENT = (0, 0, 331, 331, 1569034288, 1569034619, 331)
XML_ENABLE = 276
BLOCK = 4096
VBMETA_OFFSET = 2_881_945_600
LAUNCHER = b'<Application enable="1" packageName="com.android.launcher"/>'


def at(stream, offset, count):
    stream.seek(offset)
    data = stream.read(count)
    if len(data) != count:
        raise ValueError("Unexpected end of the exact my_product image")
    return data


def launcher_xml(original):
    if (len(original) != XML_EXTENT[3] or sha256(original).hexdigest() != SOURCE_XML_SHA
            or original.count(LAUNCHER) != 1 or original[XML_ENABLE:XML_ENABLE + 1] != b"1"
            or original.index(LAUNCHER) + len(b'<Application enable="') != XML_ENABLE):
        raise ValueError("Expected the exact shipped launcher entry")
    result = original[:XML_ENABLE] + b"0" + original[XML_ENABLE + 1:]
    root = ET.fromstring(result)
    if (root.findtext("version") != "20260608" or root.find("func_switch").get("value") != "1"
            or root.find("Application[@packageName='com.android.launcher']").get("enable") != "0"):
        raise ValueError("The verified launcher entry or global UniRender configuration differs")
    return result


def integrity_edits(stream, module, changed_position, key):
    tool = module["Avb"]()
    footer_offset = IMAGE_BYTES - 64
    original_footer = at(stream, footer_offset, 64)
    footer = module["AvbFooter"](original_footer)
    if (footer.encode() != original_footer or footer.original_image_size != CORE_BYTES
            or footer.vbmeta_offset != VBMETA_OFFSET or footer.vbmeta_size != 1536):
        raise ValueError("Unexpected donor my_product footer or geometry")
    reserved = at(stream, VBMETA_OFFSET, BLOCK)
    blob = reserved[:footer.vbmeta_size]
    header = module["AvbVBMetaHeader"](blob[:256])
    descriptor_start = header.SIZE + header.authentication_data_block_size + header.descriptors_offset
    descriptors = module["parse_descriptors"](blob[descriptor_start:descriptor_start + header.descriptors_size])
    tree, *properties = descriptors
    offsets, tree_bytes = module["calc_hash_level_offsets"](CORE_BYTES, BLOCK, 32)
    if (header.algorithm_type != 1 or header.public_key_metadata_size or header.flags
            or any(reserved[footer.vbmeta_size:]) or not isinstance(tree, module["AvbHashtreeDescriptor"])
            or tree.partition_name != PARTITION or tree.hash_algorithm != "sha256" or tree.flags
            or tree.image_size != CORE_BYTES or tree.tree_offset != CORE_BYTES or tree.tree_size != tree_bytes
            or tree.data_block_size != BLOCK or tree.hash_block_size != BLOCK or tree.fec_num_roots
            or CORE_BYTES + tree_bytes != VBMETA_OFFSET or len(properties) != 2
            or any(not isinstance(item, module["AvbPropertyDescriptor"]) for item in properties)):
        raise ValueError("Unexpected donor AVB descriptors or data layout")
    if sha256(module["RSAPublicKey"](str(key)).encode()).hexdigest() != OWNER_CHILD_SHA:
        raise ValueError("Expected the established owner AVB child key")

    number, within = divmod(changed_position, BLOCK)
    old = at(stream, number * BLOCK, BLOCK)
    if old[within:within + 1] != b"1":
        raise ValueError("The expected launcher byte is absent from the raw EROFS block")
    new = old[:within] + b"0" + old[within + 1:]
    edits = [(changed_position, b"0")]
    for level in offsets:
        number, within = divmod(number * 32, BLOCK)
        position = tree.tree_offset + level + number * BLOCK
        previous_digest, next_digest = (sha256(tree.salt + data).digest() for data in (old, new))
        old = at(stream, position, BLOCK)
        if old[within:within + 32] != previous_digest:
            raise ValueError("A donor AVB Merkle ancestor rejected its exact child block")
        new = old[:within] + next_digest + old[within + 32:]
        edits.append((position, new))
    if sha256(tree.salt + old).digest() != tree.root_digest:
        raise ValueError("The exact donor AVB root failed readback")
    tree.root_digest = sha256(tree.salt + new).digest()
    candidate_blob = tool._generate_vbmeta_blob(
        algorithm_name="SHA256_RSA4096", key_path=str(key), public_key_metadata_path=None,
        descriptors=descriptors, chain_partitions_use_ab=None, chain_partitions_do_not_use_ab=None,
        rollback_index=header.rollback_index, flags=header.flags,
        rollback_index_location=header.rollback_index_location, props=None, props_from_file=None,
        kernel_cmdlines=None, setup_rootfs_from_kernel=None, ht_desc_to_setup=None,
        include_descriptors_from_image=None, signing_helper=None, signing_helper_with_files=None,
        release_string=header.release_string, append_to_release_string=None,
        required_libavb_version_minor=header.required_libavb_version_minor,
    )
    if len(candidate_blob) > BLOCK:
        raise ValueError("Owner VBMeta exceeds the original reserved block")
    footer.vbmeta_size = len(candidate_blob)
    edits.extend(((VBMETA_OFFSET, candidate_blob.ljust(BLOCK, b"\0")), (footer_offset, footer.encode())))
    return edits, tree.root_digest.hex()


def stage(source, output):
    support = runpy.run_path(str(HERE / "stage-rc7-system.py"))
    read, hash_file, erofs, avb = (support[name] for name in ("read", "hash_file", "EROFS", "AVB"))
    if source.stat().st_size != IMAGE_BYTES or hash_file(source) != SOURCE_SHA:
        raise ValueError("Expected the exact measured RC9 my_product source")
    names = ("my_product.img", "my_product-receipt.json")
    if not output.is_dir() or any((output / name).exists() or (output / name).is_symlink() for name in names):
        raise ValueError("Use an existing output directory with unused my_product paths")
    dump = erofs / "dump.erofs"
    command = f"--path={XML_PATH}"
    geometry = read(dump, "-e", command, source)
    extents = [tuple(map(int, row)) for row in support["EXTENTS"].findall(geometry)]
    if extents != [XML_EXTENT]:
        raise ValueError("Unexpected my_product XML extent or EROFS geometry")
    reported = read(dump, "--cat", command, source)
    expected = launcher_xml(reported)
    module = runpy.run_path(str(avb))
    key = PROJECT / "owner-signing/child.pem"
    physical = XML_EXTENT[4] + XML_ENABLE
    with source.open("rb") as original:
        if at(original, XML_EXTENT[4], XML_EXTENT[3]) != reported:
            raise ValueError("Raw my_product XML bytes failed EROFS readback")
        edits, tree_root = integrity_edits(original, module, physical, key)

    with tempfile.TemporaryDirectory(prefix="rc9-launcher-", dir=output) as directory:
        scratch = Path(directory)
        image, receipt_path = (scratch / name for name in names)
        shutil.copyfile(source, image)
        with image.open("r+b") as candidate:
            for position, data in edits:
                candidate.seek(position)
                candidate.write(data)
        if (image.stat().st_size != IMAGE_BYTES or read(dump, "-e", command, image) != geometry
                or read(dump, "--cat", command, image) != expected):
            raise ValueError("The single-byte XML correction changed my_product geometry or metadata")
        read(erofs / "fsck.erofs", "--extract", image)
        read(sys.executable, avb, "verify_image", "--image", image, "--key", key)
        record = {"model": "SM-G998B", "image_bytes": IMAGE_BYTES, "source_sha256": SOURCE_SHA,
                  "my_product_sha256": hash_file(image), "changed_xml": XML_PATH, "xml_version": 20260608,
                  "old_xml_sha256": SOURCE_XML_SHA, "xml_sha256": sha256(expected).hexdigest(),
                  "xml_image_byte_offset": physical, "core_bytes_changed": 1, "launcher_uni_render_enabled": False,
                  "global_uni_render_enabled": True, "erofs_metadata_identical": True, "erofs_check_passed": True,
                  "standalone_owner_avb_verified": True, "avb_child_public_key_sha256": OWNER_CHILD_SHA,
                  "avb_root_digest": tree_root, "sparse_block_indices": sorted(position // BLOCK for position, _ in edits),
                  "handset_execution_verified": False}
        receipt_path.write_text(json.dumps(record, indent=2) + "\n")
        for name in names:
            (scratch / name).rename(output / name)
        print(json.dumps(record, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    stage(arguments.source, arguments.output)
