#!/usr/bin/env python3
"""Build and compare a System EROFS image with one additional root mountpoint."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile


BASELINE_SHA = "084f0f4d59f01702acc8d112b8734b76cf1809a37e337378fdcdf6c8fffececc"
MANIFEST_SYSTEM_SHA = "f2adcc3b59965b0578c4a40708bb778f92a0c81a609ed2c9572261bb0c9c483e"
BASELINE_BYTES = 6702845952
BLOCK = 4096
LABEL = "u:object_r:system_file:s0"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@contextmanager
def mounted(image, target):
    target.mkdir()
    subprocess.run(["mount", "-t", "erofs", "-o", "loop,ro", image, target], check=True)
    try:
        yield target
    finally:
        subprocess.run(["umount", target], check=True)


def attrs(path):
    return {name: os.getxattr(path, name, follow_symlinks=False)
            for name in os.listxattr(path, follow_symlinks=False)}


def tar_mountpoint(path, original_root, name="my_manifest"):
    root = original_root.lstat()
    with tarfile.open(path, "x", format=tarfile.PAX_FORMAT) as archive:
        # Retain the System root's explicit ownership and security xattrs as it gains a child.
        entry = tarfile.TarInfo(".")
        entry.type = tarfile.DIRTYPE
        entry.mode = stat.S_IMODE(root.st_mode)
        entry.uid, entry.gid = root.st_uid, root.st_gid
        entry.mtime = root.st_mtime
        # The 16-byte root inode xattr body contains a shared reference. Re-encoding
        # its label inline exceeds that reservation in this version of mkfs.erofs.
        archive.addfile(entry)
        mountpoint = tarfile.TarInfo(name)
        mountpoint.type = tarfile.DIRTYPE
        mountpoint.mode = 0o755
        mountpoint.mtime = int(root.st_mtime)
        mountpoint.pax_headers["SCHILY.xattr.security.selinux"] = LABEL + "\0"
        archive.addfile(mountpoint)


def restore_root_xattrs(original, image, tools):
    dump = tools / "dump.erofs"

    def root_location(path):
        summary = subprocess.check_output([dump, "-s", path], text=True)
        metadata_block = int(re.search(r"Filesystem inode metadata start block:\s+(\d+)", summary)[1])
        info = subprocess.check_output([dump, "--path=/", path], text=True)
        nid = int(re.search(r"NID:\s+(\d+)", info)[1])
        if "Inode size: 32   Xattr size: 16" not in info:
            raise ValueError("Unexpected System root inode xattr reservation")
        return metadata_block * BLOCK + nid * 32 + 32

    with original.open("rb") as before, image.open("r+b") as after:
        before.seek(root_location(original))
        body = before.read(16)
        offset = root_location(image)
        after.seek(offset)
        provisional = after.read(16)
        if len(body) != 16 or len(provisional) != 16 or body[4] != 1 or provisional[4] != 0:
            raise ValueError("Unexpected original or provisional root xattr reference count")
        after.seek(offset)
        after.write(body)


def restore_superblock(original, image):
    # A shared root xattr may be within the superblock's first-block checksum.
    def checksum(block):
        data = bytearray(block[1024:])
        struct.pack_into("<I", data, 4, 0)
        crc = 0xffffffff
        for byte in data:
            crc ^= byte
            for _ in range(8):
                crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
        return crc

    feature = 1024 + 80
    with original.open("rb") as source, image.open("r+b") as target:
        old = source.read(BLOCK)
        new = bytearray(target.read(BLOCK))
        if checksum(old) != struct.unpack_from("<I", old, 1028)[0]:
            raise ValueError("Original EROFS checksum did not verify")
        old_flags, = struct.unpack_from("<I", old, feature)
        new_flags, = struct.unpack_from("<I", new, feature)
        # Incremental tar mode omitted the original LZ4 zero-padding flag. All
        # original compressed data is retained, so its decoding properties must follow it.
        if old_flags ^ new_flags not in (0, 1) or new_flags & ~old_flags:
            raise ValueError("Unexpected EROFS incompatible feature difference")
        struct.pack_into("<I", new, feature, old_flags)
        struct.pack_into("<I", new, 1028, checksum(new))
        target.seek(0)
        target.write(new)


def inventory(root):
    return {path.relative_to(root): path for folder, children, files in os.walk(root)
            for path in (Path(folder) / name for name in children + files)}


def snapshot(path):
    value = path.lstat()
    return (value.st_mode, value.st_uid, value.st_gid, value.st_size, value.st_mtime_ns,
            value.st_ino, value.st_nlink, value.st_rdev, attrs(path),
            os.readlink(path) if path.is_symlink() else None)


def verify_trees(before, after, name="my_manifest"):
    old, new = inventory(before), inventory(after)
    addition = Path(name)
    if set(old) != set(new) - {addition} or addition not in new:
        raise ValueError("System path inventory differs outside the requested mountpoint")
    a, b = before.lstat(), after.lstat()
    if (a.st_mode, a.st_uid, a.st_gid, a.st_mtime_ns, attrs(before)) != (b.st_mode, b.st_uid, b.st_gid, b.st_mtime_ns, attrs(after)):
        raise ValueError("System root permissions, times or xattrs changed")
    new_dir = new[addition]
    mode = new_dir.lstat()
    if (not stat.S_ISDIR(mode.st_mode) or stat.S_IMODE(mode.st_mode) != 0o755 or
            (mode.st_uid, mode.st_gid) != (0, 0) or any(new_dir.iterdir()) or
            attrs(new_dir).get("security.selinux", b"").rstrip(b"\0") != LABEL.encode()):
        raise ValueError("New mountpoint did not preserve the required permissions or label")
    checked_paths = 0
    for name, before_path in old.items():
        after_path = new[name]
        if snapshot(before_path) != snapshot(after_path):
            raise ValueError(f"Metadata changed for {name}")
        if stat.S_ISREG(before_path.lstat().st_mode) and sha(before_path) != sha(after_path):
            raise ValueError(f"Content changed for {name}")
        checked_paths += 1
    return checked_paths


def finish(original, tools, key, output, working, salt, name="my_manifest", source_hash=BASELINE_SHA):
    system = output / "system.img"
    restore_superblock(original, system)
    with mounted(original, working / "verify-original") as before, mounted(system, working / "verify-candidate") as after:
        paths = verify_trees(before, after, name)
    print(f"Verified all {paths} existing paths and the new mountpoint", flush=True)
    sign_system(tools, key, output, salt, paths, name, source_hash)


def sign_system(tools, key, output, salt, paths, name="my_manifest", source_hash=BASELINE_SHA):
    system = output / "system.img"
    avb = tools / "avbtool"
    environment = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"]}
    # AOSP hashes 4 KiB leaves individually. Buffer its image file on DrvFS so
    # those reads do not each become a Windows filesystem request.
    bootstrap = '''import builtins, os, runpy, sys
tool, image, *arguments = sys.argv[1:]
original_open = builtins.open
def buffered(path, mode="r", *args, **kwargs):
    if not args and "buffering" not in kwargs and path == image and mode in ("rb", "r+b"):
        kwargs["buffering"] = 8 << 20
    return original_open(path, mode, *args, **kwargs)
builtins.open = buffered
sys.argv = [tool, *arguments]
runpy.run_path(tool, run_name="__main__")
'''
    launch = [sys.executable, "-c", bootstrap, avb, system]
    subprocess.run([*launch, "add_hashtree_footer", "--image", system, "--partition_size", str(BASELINE_BYTES),
                    "--partition_name", "system", "--hash_algorithm", "sha256", "--algorithm", "SHA256_RSA4096",
                    "--key", key, "--salt", salt], env=environment, check=True)
    subprocess.run([*launch, "verify_image", "--image", system, "--key", key], env=environment, check=True)
    if system.stat().st_size != BASELINE_BYTES:
        raise ValueError("Prepared System does not fit the existing partition")
    receipt = {"original_sha256": source_hash, "candidate_sha256": sha(system), "candidate_bytes": BASELINE_BYTES,
               "existing_paths_verified": paths, "added_path": f"/{name}", "mountpoint_selinux_label": LABEL,
               "signed_system_hashtree_verified": True, "handset_boot_verified": False}
    (output / "system-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2))


def build(original, tools, key, output, engineering=False):
    name = "my_engineering" if engineering else "my_manifest"
    source_hash = MANIFEST_SYSTEM_SHA if engineering else BASELINE_SHA
    if original.stat().st_size != BASELINE_BYTES or sha(original) != source_hash:
        raise ValueError("Original System does not match the handset's verified image")
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    avb = tools / "avbtool"
    info = subprocess.check_output([avb, "info_image", "--image", original], text=True)
    fs_bytes = int(re.search(r"^Original image size:\s+(\d+)", info, re.M)[1])
    salt = re.search(r"^\s+Salt:\s+([a-f0-9]+)", info, re.M)[1]
    if fs_bytes % BLOCK or fs_bytes >= BASELINE_BYTES or "SHA256_RSA4096" not in info:
        raise ValueError("Unexpected original AVB image geometry")
    system = output / "system.img"
    with tempfile.TemporaryDirectory(prefix="p3s-manifest-root-") as tmp:
        temp = Path(tmp)
        with original.open("rb") as source, system.open("xb") as target:
            remaining = fs_bytes
            while remaining:
                chunk = source.read(min(remaining, 16 << 20))
                if not chunk:
                    raise ValueError("Original System ended early")
                target.write(chunk)
                remaining -= len(chunk)
        print("Copied the exact EROFS filesystem prefix", flush=True)
        with mounted(original, temp / "original") as before:
            update = temp / "mountpoint.tar"
            tar_mountpoint(update, before, name)
            subprocess.run([tools / "mkfs.erofs", "--incremental=data", "--tar=f",
                            system, update], check=True)
            restore_root_xattrs(original, system, tools)
        finish(original, tools, key, output, temp, salt, name, source_hash)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("original", "tools", "key", "output"):
        parser.add_argument(option, type=Path)
    parser.add_argument("--engineering", action="store_true")
    args = parser.parse_args()
    build(args.original, args.tools, args.key, args.output, args.engineering)
