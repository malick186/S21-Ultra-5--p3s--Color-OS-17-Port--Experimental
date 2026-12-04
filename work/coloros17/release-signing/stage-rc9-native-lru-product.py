#!/usr/bin/env python3
"""Preserve the native P3S MGLRU default in the exact installed RC9 Product image."""

import argparse
import ctypes
from hashlib import file_digest, sha256
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
EROFS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin")
AVB = HERE.parent / "donor-research/aosp-avbtool-native.py"
TARGET = "/bin/init.oplus.nandswap.sh"
SOURCE = "a80ef58e15a0a600499d7d54e36489bbd3d7d651706d90134582cf2ec61a62b4"
SOURCE_SCRIPT = "795c984e882a90f53af2d6b1349affb4bae735fae6b4642595d4276033fb4bb1"
SOURCE_ROOT = bytes.fromhex("a146a9b286c9f3320b1bc5399d3614bb4f074a1626d58cc5b67600df912a0ce9")
BLOCK = 4096
IMAGE_BYTES = 165396480
CORE_BYTES = 163524608
VBMETA_OFFSET = 164818944
EXTENT = (0, 0, 32369, 32369, 155283456, 155295744, 12288)
DISABLE = b"\t\techo 0 > /sys/kernel/mm/lru_gen/enabled\n"
POST_FS = (
    b"function post_fs_data()\n{\n\tezr_str=`cat /proc/meminfo | grep \"Ezr:\"`\n\n"
    b"\t#multi-gen LRU should never be disabled when ERZ is enabled\n"
    b"\tif [ -z \"$ezr_str\" ]; then\n" + DISABLE + b"\tfi\n}\n"
)


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def read(*args):
    return subprocess.run(args, check=True, capture_output=True).stdout


def replace_action(original):
    if len(original) != EXTENT[3] or sha256(original).hexdigest() != SOURCE_SCRIPT or original.count(POST_FS) != 1:
        raise ValueError("Product does not contain the exact audited RAM initialization script")
    keep_default = b"\t\t: # Preserve native LRU defaults".ljust(len(DISABLE) - 1) + b"\n"
    changed_block = POST_FS.replace(DISABLE, keep_default)
    updated = original.replace(POST_FS, changed_block)
    if len(updated) != len(original):
        raise ValueError("The native LRU change would resize the existing inode")
    return updated


def replace_extent(image, original, updated):
    _, _, _, length, start, _, capacity = EXTENT
    lz4 = ctypes.CDLL("liblz4.so.1")
    decode = lz4.LZ4_decompress_safe_partial
    encode = lz4.LZ4_compress_HC
    for operation in (decode, encode):
        operation.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
        operation.restype = ctypes.c_int

    def unpack(raw):
        payload = raw.lstrip(b"\0")
        result = ctypes.create_string_buffer(length)
        if not payload or decode(payload, result, len(payload), length, length) != length:
            raise ValueError("The exact Product cluster did not decode as LZ4")
        return result.raw

    with image.open("r+b") as stream:
        stream.seek(start)
        compressed = stream.read(capacity)
        if len(compressed) != capacity or unpack(compressed) != original:
            raise ValueError("The existing physical cluster does not match the audited script")
        result = ctypes.create_string_buffer(capacity)
        written = encode(updated, result, length, capacity, 12)
        if not 0 < written <= capacity:
            raise ValueError("The updated script does not fit in its original allocation")
        replacement = result.raw[:written].rjust(capacity, b"\0")
        if unpack(replacement) != updated:
            raise ValueError("The updated compressed cluster failed verification")
        stream.seek(start)
        stream.write(replacement)


def refresh_unsigned_hashtree(source, image):
    avb = runpy.run_path(str(AVB))
    with source.open("rb") as stream:
        stream.seek(-64, 2)
        footer = avb["AvbFooter"](stream.read(64))
        if (footer.original_image_size, footer.vbmeta_offset, footer.vbmeta_size) != (CORE_BYTES, VBMETA_OFFSET, 704):
            raise ValueError("Unexpected Product AVB layout")
        stream.seek(VBMETA_OFFSET)
        blob = stream.read(footer.vbmeta_size)
    header = avb["AvbVBMetaHeader"](blob[:256])
    descriptor_at = header.SIZE + header.authentication_data_block_size + header.descriptors_offset
    tree, *properties = avb["parse_descriptors"](blob[descriptor_at:descriptor_at + header.descriptors_size])
    offsets, tree_size = avb["calc_hash_level_offsets"](CORE_BYTES, BLOCK, 32)
    if (header.algorithm_type != 0 or not isinstance(tree, avb["AvbHashtreeDescriptor"])
            or tree.partition_name != "product" or tree.hash_algorithm != "sha256"
            or tree.root_digest != SOURCE_ROOT or tree.image_size != CORE_BYTES
            or tree.tree_offset != CORE_BYTES or tree.tree_size != tree_size
            or tree.data_block_size != BLOCK or tree.hash_block_size != BLOCK
            or tree.flags or tree.fec_num_roots or CORE_BYTES + tree_size != VBMETA_OFFSET
            or len(properties) != 2 or not all(isinstance(item, avb["AvbPropertyDescriptor"]) for item in properties)):
        raise ValueError("Unexpected Product AVB metadata or standalone signature state")
    old_descriptor = tree.encode()
    with image.open("r+b") as stream:
        new_root, new_tree = avb["generate_hash_tree"](stream, CORE_BYTES, BLOCK, "sha256", tree.salt,
                                                       0, offsets, tree_size)
        if len(new_tree) != tree_size or new_root == SOURCE_ROOT:
            raise ValueError("The modified Product must produce a new root without resizing its hashtree")
        tree.root_digest = new_root
        new_descriptor = tree.encode()
        if (len(new_descriptor) != len(old_descriptor)
                or blob[descriptor_at:descriptor_at + len(old_descriptor)] != old_descriptor
                or old_descriptor.replace(SOURCE_ROOT, new_root) != new_descriptor):
            raise ValueError("Only the existing Product hashtree root digest may change in the descriptor")
        stream.seek(CORE_BYTES)
        stream.write(new_tree)
        stream.seek(VBMETA_OFFSET + descriptor_at)
        stream.write(new_descriptor)
    return new_root, VBMETA_OFFSET + descriptor_at + old_descriptor.index(SOURCE_ROOT)


def verify_delta(source, image, root_offset):
    changes = []
    with source.open("rb") as before, image.open("rb") as after:
        for offset in range(0, IMAGE_BYTES, BLOCK):
            old = before.read(BLOCK)
            new = after.read(BLOCK)
            if len(old) != BLOCK or len(new) != BLOCK:
                raise ValueError("Product image length differed during transfer comparison")
            if old == new:
                continue
            changes.append(offset // BLOCK)
            if EXTENT[4] <= offset < EXTENT[5] or CORE_BYTES <= offset < VBMETA_OFFSET:
                continue
            first, last = root_offset - offset, root_offset - offset + 32
            if not 0 <= first < last <= BLOCK or old[:first] != new[:first] or old[last:] != new[last:]:
                raise ValueError(f"An unchanged Product block differs at {offset}")
    return changes


def stage(source, output):
    if source.stat().st_size != IMAGE_BYTES or digest(source) != SOURCE:
        raise ValueError("Expected the exact handset Product source")
    image = output / "product-unsigned.img"
    receipt = output / "product-unsigned-receipt.json"
    if not output.is_dir() or image.exists() or receipt.exists():
        raise ValueError("Use an existing output directory with unused Product candidate paths")
    helper = runpy.run_path(str(HERE / "stage-rc7-system.py"))
    dump = EROFS / "dump.erofs"
    target = f"--path={TARGET}"
    extent_map = read(dump, "-e", target, source)
    extents = [tuple(map(int, row)) for row in helper["EXTENTS"].findall(extent_map)]
    if extents != [EXTENT]:
        raise ValueError("The original Product script extent or inode differs")
    original = read(dump, "--cat", target, source)
    updated = replace_action(original)
    subprocess.run(["bash", "-n"], input=updated, check=True)
    read(sys.executable, AVB, "verify_image", "--image", source)

    with tempfile.TemporaryDirectory(prefix="rc9-lru-", dir=output) as scratch:
        candidate = Path(scratch) / "product.img"
        shutil.copyfile(source, candidate)
        replace_extent(candidate, original, updated)
        new_root, root_offset = refresh_unsigned_hashtree(source, candidate)
        changed_blocks = verify_delta(source, candidate, root_offset)
        if (candidate.stat().st_size != IMAGE_BYTES or read(dump, "-e", target, candidate) != extent_map
                or read(dump, "--cat", target, candidate) != updated):
            raise ValueError("The patched Product script or its extent failed readback")
        read(EROFS / "fsck.erofs", "--extract", candidate)
        read(sys.executable, AVB, "verify_image", "--image", candidate)
        result = {"model": "SM-G998B", "source_product_sha256": SOURCE,
                  "product_sha256": digest(candidate), "image_bytes": IMAGE_BYTES,
                  "only_changed_file": TARGET, "source_script_sha256": SOURCE_SCRIPT,
                  "script_sha256": sha256(updated).hexdigest(), "changed_blocks": changed_blocks,
                  "avb_root": new_root.hex(), "standalone_avb_algorithm": "NONE",
                  "erofs_and_standalone_avb_verified": True, "nand_swap_backend_changed": False,
                  "selinux_policy_changed": False, "owner_zip_signed": False}
        candidate.replace(image)
        receipt.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    stage(**vars(cli.parse_args()))
