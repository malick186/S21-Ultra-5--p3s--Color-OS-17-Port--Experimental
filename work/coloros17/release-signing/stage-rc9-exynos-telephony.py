#!/usr/bin/env python3
"""Rebuild the installed RC9 System with the verified Exynos telephony JAR."""

import argparse
from hashlib import file_digest, sha256
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
TOOLS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin")
AVB = HERE.parent / "donor-research/aosp-avbtool-native.py"
ORIGINAL_SYSTEM = "ac624e5278e1ed9b8bd8595d8c754c6216cb18669b7f3567aaa7fb9fccfb7986"
ORIGINAL_JAR = "a97fc736e22c99be82fbfb454613ebbf6bf2e8343c8b0107a16db41d5d50143c"
PATCHED_JAR = "8f17308ed399e9deca34d058b36730c8a464725dccf714efbaa0cc9f3f2df57b"
PATCHED_VERITY = "dae0d884dc6945a8ed0b75036b0e345fd95b46ae9fed661a34fbaa28ce329689"
JAR = Path("system/framework/telephony-common.jar")
VERITY = JAR.with_suffix(".jar.fsv_meta")
BLOCK = 4096
CORE_BYTES = 801_275_904
IMAGE_BYTES = 807_600_128
SYSTEM_FILE_LABEL = b"u:object_r:system_file:s0\0"


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def verity_metadata(payload):
    data = payload
    levels = []
    while len(data) > BLOCK:
        hashes = b"".join(sha256(data[i:i + BLOCK].ljust(BLOCK, b"\0")).digest()
                          for i in range(0, len(data), BLOCK))
        data = hashes.ljust((len(hashes) + BLOCK - 1) // BLOCK * BLOCK, b"\0")
        levels.append(data)
    header = bytearray(BLOCK)
    struct.pack_into("<IBBBBIQ", header, 0, 1, 1, 1, 12, 0, 0, len(payload))
    header[20:52] = sha256(data.ljust(BLOCK, b"\0")).digest()
    return bytes(header) + b"".join(reversed(levels))


def renamed_path(path, rename):
    if rename is None or not path.is_relative_to(rename[0]):
        return path
    return rename[1] / path.relative_to(rename[0])


def copy_tree_to_tar(root, archive_path, inventory, attrs, replacements, additions, addition_metadata=None,
                     rename=None):
    addition_metadata = addition_metadata or {}
    files = {Path("."): root, **inventory(root)}
    if files.keys() & additions.keys():
        raise ValueError("New System paths overlap existing files")
    if rename is not None:
        old, new = rename
        if (old.parent != new.parent or old == new or old not in files or not files[old].is_dir()
                or new in files or any(path.is_relative_to(new) for path in additions)):
            raise ValueError("Expected a single System directory rename to an unused sibling")
    for name in additions:
        if name.is_absolute() or ".." in name.parts:
            raise ValueError(f"Invalid new System path: {name}")
        if name.parent not in files and name.parent not in additions:
            raise ValueError(f"Missing parent of new System path: {name}")
    with tarfile.open(archive_path, "x", format=tarfile.PAX_FORMAT) as archive:
        for name, path in sorted(files.items()):
            entry = archive.gettarinfo(str(path), renamed_path(name, rename).as_posix())
            if entry is None:
                raise ValueError(f"Unsupported path in source System: {name}")
            seconds, nanoseconds = divmod(path.lstat().st_mtime_ns, 1_000_000_000)
            entry.pax_headers["mtime"] = f"{seconds}.{nanoseconds:09d}"
            entry.pax_headers.update({f"SCHILY.xattr.{key}": value.decode("utf-8", "surrogateescape")
                                      for key, value in attrs(path).items()})
            if name in replacements:
                if not entry.isfile() or path.stat().st_nlink != 1:
                    raise ValueError(f"Expected a single regular file for {name}")
                payload = replacements[name]
                entry.size = len(payload)
                archive.addfile(entry, BytesIO(payload))
            elif entry.isfile():
                with path.open("rb") as content:
                    archive.addfile(entry, content)
            else:
                archive.addfile(entry)
        for name, content in sorted(additions.items()):
            entry = tarfile.TarInfo(name.as_posix())
            default_mode = 0o755 if content is None else 0o644
            mode, label = addition_metadata.get(name, (default_mode, SYSTEM_FILE_LABEL))
            entry.mode = mode
            entry.pax_headers["SCHILY.xattr.security.selinux"] = label.decode()
            if content is None:
                entry.type = tarfile.DIRTYPE
                archive.addfile(entry)
            else:
                entry.size = len(content)
                archive.addfile(entry, BytesIO(content))


def verify_tree(before, after, inventory, attrs, replacements, additions, addition_metadata=None, rename=None):
    addition_metadata = addition_metadata or {}
    original = {Path("."): before, **inventory(before)}
    candidate = {Path("."): after, **inventory(after)}
    expected_paths = {renamed_path(path, rename) for path in original} | additions.keys()
    if expected_paths != candidate.keys():
        raise ValueError(f"System paths changed: {sorted(expected_paths ^ candidate.keys())[:12]}")
    for name, source in original.items():
        target = candidate[renamed_path(name, rename)]
        a, b = source.lstat(), target.lstat()
        added_subdirs = sum(path.parent == name and contents is None for path, contents in additions.items())
        old_metadata = (a.st_mode, a.st_uid, a.st_gid, a.st_mtime_ns, a.st_nlink + added_subdirs,
                        a.st_rdev, attrs(source))
        new_metadata = (b.st_mode, b.st_uid, b.st_gid, b.st_mtime_ns, b.st_nlink, b.st_rdev, attrs(target))
        if old_metadata != new_metadata:
            raise ValueError(f"System metadata changed for {name}: {old_metadata!r} != {new_metadata!r}")
        if name in replacements:
            if target.read_bytes() != replacements[name]:
                raise ValueError(f"Replacement file failed readback: {name}")
        elif stat.S_ISREG(a.st_mode) and digest(source) != digest(target):
            raise ValueError(f"Unrelated System file changed: {name}")
        elif stat.S_ISLNK(a.st_mode) and source.readlink() != target.readlink():
            raise ValueError(f"System symlink target changed: {name}")
    for name, contents in additions.items():
        target = candidate[name]
        info = target.lstat()
        default_mode = 0o755 if contents is None else 0o644
        mode, label = addition_metadata.get(name, (default_mode, SYSTEM_FILE_LABEL))
        expected_mode = (stat.S_IFDIR if contents is None else stat.S_IFREG) | mode
        if (info.st_mode, info.st_uid, info.st_gid, info.st_mtime_ns) != (expected_mode, 0, 0, 0):
            raise ValueError(f"New System path metadata differs: {name}")
        if attrs(target) != {"security.selinux": label}:
            raise ValueError(f"New System path security label differs: {name}")
        if contents is not None and target.read_bytes() != contents:
            raise ValueError(f"New System file failed readback: {name}")
    return len(candidate)


def stage(original, jar, output, prepare_replacements=None, expected_jar=PATCHED_JAR,
          expected_verity=PATCHED_VERITY, additions=None, source_sha256=ORIGINAL_SYSTEM,
          source_telephony_sha256=ORIGINAL_JAR, addition_metadata=None, rename=None):
    if original.stat().st_size != IMAGE_BYTES or digest(original) != source_sha256:
        raise ValueError("System differs from the verified RC9 handset capture")
    receipt_path = output.with_name("system-receipt.json")
    if output.exists() or receipt_path.exists():
        raise FileExistsError("Use unused candidate image and receipt paths")
    replacements = {}
    if jar is not None:
        patched = jar.read_bytes()
        if sha256(patched).hexdigest() != expected_jar:
            raise ValueError("Unexpected Exynos telephony JAR")
        sidecar = verity_metadata(patched)
        if sha256(sidecar).hexdigest() != expected_verity:
            raise ValueError("Unexpected patched telephony fs-verity metadata")
        replacements = {JAR: patched, VERITY: sidecar}
    additions = additions or {}
    if addition_metadata and not addition_metadata.keys() <= additions.keys():
        raise ValueError("Metadata override for a path outside the additions")
    mount_helpers = runpy.run_path(str(HERE.parent / "integration-build/build-monster-manifest-root.py"))
    mounted, inventory, attrs = (mount_helpers[x] for x in ("mounted", "inventory", "attrs"))
    avb = runpy.run_path(str(AVB))
    build_tail = runpy.run_path(str(HERE / "avb-components.py"))["make_hashtree_tail"]
    dump = TOOLS / "dump.erofs"
    source_info = subprocess.check_output([dump, "-s", original], text=True)
    uuid = re.search(r"^Filesystem UUID:\s+(\S+)", source_info, re.M)[1]
    with original.open("rb") as stream:
        stream.seek(CORE_BYTES)
        original_tail = stream.read()
    footer = avb["AvbFooter"](original_tail[-64:])
    start = footer.vbmeta_offset - CORE_BYTES
    blob = original_tail[start:start + footer.vbmeta_size]
    header = avb["AvbVBMetaHeader"](blob[:256])
    start = header.SIZE + header.authentication_data_block_size + header.descriptors_offset
    descriptor, = avb["parse_descriptors"](blob[start:start + header.descriptors_size])
    _, filesystem_size, expected_tail = build_tail(avb, avb["Avb"](), original, "system", descriptor.salt)
    if filesystem_size != CORE_BYTES or original_tail != expected_tail:
        raise ValueError("Current System has an unexpected AVB footer or hashtree")

    with tempfile.TemporaryDirectory(prefix="rc9-telephony-erofs-") as folder:
        intermediate = Path(folder)
        # Linux-mounted storage keeps loop reads and full metadata verification local.
        old_image = intermediate / "original.img"
        shutil.copyfile(original, old_image)
        archive = intermediate / "system.tar"
        candidate = intermediate / "system.img"
        with mounted(old_image, intermediate / "before") as before:
            old_jar = (before / JAR).read_bytes()
            if sha256(old_jar).hexdigest() != source_telephony_sha256:
                raise ValueError("System does not contain the expected source telephony JAR")
            old_verity = (before / VERITY).read_bytes()
            if verity_metadata(old_jar) != old_verity:
                raise ValueError("Generated fs-verity metadata did not reproduce the original")
            if jar is None:
                expected_jar = source_telephony_sha256
                expected_verity = sha256(old_verity).hexdigest()
            if prepare_replacements is not None:
                additional = prepare_replacements(before)
                if {JAR, VERITY} & additional.keys():
                    raise ValueError("Additional changes overlap the verified telephony replacements")
                replacements.update(additional)
            print("Staging System files and xattrs", flush=True)
            copy_tree_to_tar(before, archive, inventory, attrs, replacements, additions, addition_metadata, rename)
            print("Rebuilding System with LZ4HC", flush=True)
            subprocess.run([TOOLS / "mkfs.erofs", "--quiet", "--preserve-mtime", "-b4096", "-C65536",
                            "-zlz4hc,level=12", "--workers=8", f"-U{uuid}",
                            "--tar=f", candidate, archive], check=True)
            if candidate.stat().st_size > CORE_BYTES:
                raise ValueError(f"Rebuilt EROFS exceeds existing System by {candidate.stat().st_size - CORE_BYTES} bytes")
            with mounted(candidate, intermediate / "after") as after:
                paths = verify_tree(before, after, inventory, attrs, replacements, additions, addition_metadata, rename)

        with candidate.open("r+b") as stream:
            stream.truncate(CORE_BYTES)
        updated, size, tail = build_tail(avb, avb["Avb"](), candidate, "system", descriptor.salt)
        if size != CORE_BYTES or len(tail) != len(original_tail) or updated.root_digest == descriptor.root_digest:
            raise ValueError("New System hashtree differs in geometry or did not change")
        with candidate.open("ab") as stream:
            stream.write(tail)
        subprocess.run([sys.executable, AVB, "verify_image", "--image", candidate], check=True)
        subprocess.run([TOOLS / "fsck.erofs", "--extract", candidate], check=True)
        if candidate.stat().st_size != IMAGE_BYTES:
            raise ValueError("System partition geometry changed")
        receipt = {"model": "SM-G998B", "source_sha256": source_sha256,
                   "system_sha256": digest(candidate),
                   "image_bytes": IMAGE_BYTES, "paths_verified": paths,
                   "only_changed_files": [str(path) for path in replacements], "jar_sha256": expected_jar,
                   "jar_fsverity_metadata_sha256": expected_verity, "partition_footer_verified": True,
                   "all_filesystem_metadata_verified": True, "erofs_check_passed": True,
                   "standalone_hashtree_verified": True, "enforcing_policy_changed": False}
        if jar is None:
            receipt["telephony_files_preserved"] = True
        if additions:
            receipt["added_filesystem_paths"] = [str(path) for path in additions]
        if rename is not None:
            receipt["renamed_directory"] = [str(path) for path in rename]
        with candidate.open("rb") as source, output.open("xb") as destination:
            shutil.copyfileobj(source, destination, length=4 << 20)
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
        print(json.dumps(receipt, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("original", "jar", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    stage(**vars(parser.parse_args()))
