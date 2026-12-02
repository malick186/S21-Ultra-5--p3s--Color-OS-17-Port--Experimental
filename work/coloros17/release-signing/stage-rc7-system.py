#!/usr/bin/env python3
"""Replace the exact RC6 init microfix's EROFS cluster without repacking metadata."""

import argparse
from contextlib import contextmanager
import ctypes
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile


PROJECT = Path(__file__).resolve().parent.parent
HERE = PROJECT / "release-signing"
BASE = PROJECT / "runtime-fix/owner-system/system.host-fixture.erofs"
BASE_TAIL = HERE / "owner-rom-avb/system.avb-tail"
EROFS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin")
AVB = PROJECT / "donor-research/aosp-avbtool-native.py"
TARGET = "/system/bin/init"
CORE_BYTES = 801_275_904
IMAGE_BYTES = 807_600_128
CORE_SHA = "f381ffee4f613fd317f0b20fb053f19ebc2abb94d8e84e583c5737e2e14058b1"
IMAGE_SHA = "30bc19b424706735f8977c32dd5593c5b3a13c7844f52df94aa54d9e50b07d31"
SOURCE_INIT_SHA = "61ac86a67ff6c008aa3cd72dacf1042b73caeb80a98067be05b5893c8ff75abc"
PATCHED_INIT_SHA = "bd08d667dc396a533c9558238f9583dfc61115ff29f6395a6f12634cd14d5cee"
INIT_BYTES = 2_921_104
BYTE_OFFSET = 1_179_333
BLOCK = 4096
TARGET_EXTENT = (42, 1_170_220, 1_191_837, 21_617, 257_970_176, 257_986_560, 16_384)
EXTENTS = re.compile(rb"^\s*(\d+):\s*(\d+)\.\.\s*(\d+)\s*\|\s*(\d+)\s*:\s*"
                     rb"(\d+)\.\.\s*(\d+)\s*\|\s*(\d+)\s*$", re.M)


def digest(value):
    return sha256(value).hexdigest()


def hash_file(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def read(*args):
    return subprocess.run([str(arg) for arg in args], check=True, capture_output=True).stdout


def verify_init(new, proof):
    expected = {"path_inside_system": TARGET, "original_sha256": SOURCE_INIT_SHA,
                "patched_sha256": PATCHED_INIT_SHA, "bytes": INIT_BYTES, "changed_byte_offsets": [BYTE_OFFSET],
                "old_instruction_hex": "91005e76", "new_instruction_hex": "91009676"}
    old = read(EROFS / "dump.erofs", "--cat", f"--path={TARGET}", BASE)
    if (any(proof.get(key) != value for key, value in expected.items())
            or len(old) != INIT_BYTES or digest(old) != SOURCE_INIT_SHA
            or digest(new) != PATCHED_INIT_SHA or old[BYTE_OFFSET] != 0x5e
            or new != old[:BYTE_OFFSET] + b"\x96" + old[BYTE_OFFSET + 1:]):
        raise ValueError("System staging requires the exact single-byte donor init parser correction")
    return old


def copy_core(candidate, tail):
    checksum = sha256()
    length = 0
    with BASE.open("rb") as original, candidate.open("xb") as result:
        while data := original.read(4 << 20):
            checksum.update(data)
            result.write(data)
            length += len(data)
    if checksum.hexdigest() != CORE_SHA or length != CORE_BYTES:
        raise ValueError("The original EROFS core differs from the exact pre-release System")
    checksum.update(tail)
    if length + len(tail) != IMAGE_BYTES or checksum.hexdigest() != IMAGE_SHA:
        raise ValueError("The original System core and integrity tail do not reproduce the exact RC6 image")


def patch_cluster(image, old, new):
    report = read(EROFS / "dump.erofs", "-e", f"--path={TARGET}", image)
    extents = [tuple(map(int, row)) for row in EXTENTS.findall(report)]
    selected = [row for row in extents if row[1] <= BYTE_OFFSET < row[2]]
    if len(extents) != 115 or selected != [TARGET_EXTENT] or extents[-1][2] != INIT_BYTES:
        raise ValueError("The original init file has a different EROFS extent map")
    _, low, high, length, start, end, capacity = TARGET_EXTENT

    lz4 = ctypes.CDLL("liblz4.so.1")
    unpack = lz4.LZ4_decompress_safe_partial
    unpack.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
    unpack.restype = ctypes.c_int
    compress = lz4.LZ4_compress_HC
    compress.argtypes = unpack.argtypes
    compress.restype = ctypes.c_int

    def decode(data):
        payload = data.lstrip(b"\0")
        output = ctypes.create_string_buffer(length)
        if not payload or unpack(payload, output, len(payload), length, length) != length:
            raise ValueError("The exact init EROFS cluster failed LZ4 decoding")
        return output.raw

    with image.open("r+b") as stream:
        stream.seek(start)
        before = stream.read(capacity)
        if decode(before) != old[low:high]:
            raise ValueError("The source compressed extent does not encode the original init bytes")
        output = ctypes.create_string_buffer(capacity)
        written = compress(new[low:high], output, length, capacity, 12)
        if not 0 < written <= capacity:
            raise ValueError("The modified init extent exceeds its exact EROFS allocation")
        updated = output.raw[:written].rjust(capacity, b"\0")
        if decode(updated) != new[low:high] or updated == before:
            raise ValueError("The candidate compressed cluster failed its direct LZ4 readback")
        stream.seek(start)
        stream.write(updated)
    return {"index": TARGET_EXTENT[0], "logical_start": low, "logical_end": high,
            "physical_start": start, "physical_end": end, "original_sha256": digest(before),
            "patched_sha256": digest(updated), "lz4_content_bytes": written, "physical_bytes": capacity}


def verify_core_delta(image):
    start, end = TARGET_EXTENT[4:6]
    position = 0
    saw_change = False
    with BASE.open("rb") as before, image.open("rb") as after:
        while old := before.read(4 << 20):
            new = after.read(len(old))
            if len(old) != len(new):
                raise ValueError("Candidate EROFS core is truncated")
            if old != new:
                first, last = max(0, start - position), min(len(old), end - position)
                if first >= last or old[:first] != new[:first] or old[last:] != new[last:]:
                    raise ValueError("An unauthorized byte outside the init data cluster changed")
                saw_change = True
            position += len(old)
        if after.read(1) or position != CORE_BYTES or not saw_change:
            raise ValueError("Candidate EROFS length or cluster replacement differs")


@contextmanager
def mounted(image):
    with tempfile.TemporaryDirectory(prefix="p3s-rc7-erofs-mount-") as directory:
        root = Path(directory)
        read("mount", "-t", "erofs", "-o", "loop,ro,nosuid,nodev,noexec", "--", image, root)
        try:
            yield root
        finally:
            read("umount", "--", root)


def verify_full_tree(image, init):
    checker = runpy.run_path(str(PROJECT / "integration-build/Verify-PartitionFixture.py"))
    plan = {"files": [{"target": TARGET.lstrip("/"), "source": str(init), "sha256": PATCHED_INIT_SHA}]}
    with mounted(BASE) as before, mounted(image) as after:
        report = checker["verify"](PROJECT, plan, before, after)
    if report["entries_verified"] != 3434 or report["unchanged_donor_entries"] != 3433:
        raise ValueError("The rebuilt System path inventory does not match the exact RC6 baseline")
    return report


def regenerate_tail(image, old_tail):
    avb = runpy.run_path(str(AVB))
    builder = runpy.run_path(str(HERE / "avb-components.py"))["make_hashtree_tail"]
    footer = avb["AvbFooter"](old_tail[-64:])
    start = footer.vbmeta_offset - CORE_BYTES
    blob = old_tail[start:start + footer.vbmeta_size]
    header = avb["AvbVBMetaHeader"](blob[:256])
    offset = header.SIZE + header.authentication_data_block_size + header.descriptors_offset
    merkle, = avb["parse_descriptors"](blob[offset:offset + header.descriptors_size])
    before, size, regenerated = builder(avb, avb["Avb"](), BASE, "system", merkle.salt)
    if size != CORE_BYTES or regenerated != old_tail or before.encode() != merkle.encode():
        raise ValueError("The exact source integrity tail does not reproduce with the canonical AVB tool")
    after, size, tail = builder(avb, avb["Avb"](), image, "system", merkle.salt)
    if len(tail) != len(old_tail) or size != CORE_BYTES or after.root_digest == before.root_digest:
        raise ValueError("The new standalone AVB integrity tail would change System geometry")
    with image.open("ab") as stream:
        stream.write(tail)
    return digest(tail)


def stage(archive, init, proof_path, output):
    build = runpy.run_path(str(HERE / "build-signed-package.py"))
    rc6 = runpy.run_path(str(HERE / "stage-rc6-release.py"))
    targets = ("system.img", "system.new.dat.br", "system.transfer.list", "system.patch.dat", "partition-receipt.json")
    if not output.is_dir() or any((output / name).exists() or (output / name).is_symlink() for name in targets):
        raise ValueError("Use an existing staging directory with unused System output names")
    with ZipFile(archive) as package:
        manifest = json.loads(package.read("p3s-image-manifest.json"))
        transfer = package.read("system.transfer.list")
        if (manifest["scope"] != "owner-unlocked-legacy-c2-rc6"
                or manifest["partitions"]["system"] != {"bytes": IMAGE_BYTES, "sha256": IMAGE_SHA}
                or transfer != build["transfer"](IMAGE_BYTES).encode() or package.read("system.patch.dat")):
            raise ValueError("The old System transfer geometry differs from exact RC6")
    proof_bytes = proof_path.read_bytes()
    updated = init.read_bytes()
    original = verify_init(updated, json.loads(proof_bytes))
    old_tail = BASE_TAIL.read_bytes()
    with tempfile.TemporaryDirectory(prefix="rc7-system-", dir=output) as folder:
        temporary = Path(folder)
        image, packed, transfer_path, patch, receipt = (temporary / name for name in targets)
        print("Copying and verifying the original System core and standalone footer.", flush=True)
        copy_core(image, old_tail)
        patch_cluster_proof = patch_cluster(image, original, updated)
        print("Checking the exact cluster substitution and the complete mounted filesystem trees.", flush=True)
        verify_core_delta(image)
        if read(EROFS / "dump.erofs", "--cat", f"--path={TARGET}", image) != updated:
            raise ValueError("EROFS raw init readback differs from the exact candidate")
        read(EROFS / "fsck.erofs", "--extract", image)
        census = verify_full_tree(image, init)
        filesystem_sha = hash_file(image)
        print("Refreshing and verifying the standalone System AVB hashtree.", flush=True)
        tail_sha = regenerate_tail(image, old_tail)
        if image.stat().st_size != IMAGE_BYTES:
            raise ValueError("The exact System partition image size changed")
        read(sys.executable, AVB, "verify_image", "--image", image)
        image_sha = hash_file(image)
        print("Compressing System and independently reading back every delivered byte.", flush=True)
        with packed.open("xb") as stream:
            subprocess.run(["brotli", "-q", "1", "-c", str(image)], check=True, stdout=stream)
        restored = sha256()
        restored_size = 0

        def measure(stream):
            nonlocal restored_size
            while chunk := stream.read(4 << 20):
                restored.update(chunk)
                restored_size += len(chunk)

        with packed.open("rb") as stream:
            build["compressed_stream"](iter(lambda: stream.read(4 << 20), b""), ["-d", "-c"], measure)
        if restored.hexdigest() != image_sha or restored_size != IMAGE_BYTES:
            raise ValueError("The new System Brotli payload does not reproduce the exact raw image")
        transfer_path.write_bytes(transfer)
        patch.write_bytes(b"")
        evidence = {"partition": "system", "filesystem": "erofs", "filesystem_bytes": CORE_BYTES,
                    "filesystem_sha256": filesystem_sha, "source_rc6_partition_sha256": IMAGE_SHA,
                    "source_rc6_filesystem_sha256": CORE_SHA, "image_path": str(output / image.name),
                    "image_sha256": image_sha, "image_bytes": IMAGE_BYTES, "data_path": str(output / packed.name),
                    "data_sha256": hash_file(packed), "data_bytes": packed.stat().st_size,
                    "transfer_list_sha256": digest(transfer), "standalone_integrity_tail_sha256": tail_sha,
                    "init_parser_proof_sha256": digest(proof_bytes), "init_path": TARGET,
                    "init_original_sha256": SOURCE_INIT_SHA, "init_patched_sha256": PATCHED_INIT_SHA,
                    "init_byte_offsets_changed": [BYTE_OFFSET], "modified_cluster": patch_cluster_proof,
                    "bytes_outside_one_init_cluster_identical": True, "full_tree_readback": census,
                    "erofs_fsck_passed": True, "exact_brotli_readback": True, "local_hashtree_verified": True}
        rc6["write_json"](receipt, evidence)
        for path in (image, packed):
            with path.open("r+b") as stream:
                os.fsync(stream.fileno())
        rc6["publish"]([(temporary / name, output / name) for name in targets])
    print(f"{image_sha}  {output / 'system.img'}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("archive", "init", "init-proof", "output"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    args = parser.parse_args()
    stage(args.archive.resolve(), args.init.resolve(), args.init_proof.resolve(), args.output.resolve())
