#!/usr/bin/env python3
"""Validate the minimal camera framework overlay on a disposable Product image."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import runpy
import stat
import struct
import subprocess
import tarfile
import tempfile
from xml.etree import ElementTree
from zipfile import ZipFile, BadZipFile


HERE = Path(__file__).resolve().parent
PRODUCT_SHA = "fdfa83dc4f453f62b07077c6f2057848b0ffdbba2a8025d54cbdb551df2a9fad"
SYSTEM_SHA = "a2c4b5ae8bb4644490f401fb15fd4c05c640ad5ca1128e5eda8f5f599cf2210d"
BASE_SIZE = 1146241024
ROOTS = (Path("framework"), Path("lib"), Path("lib64"))
XML = Path("etc/permissions/com.oplus.camera.unit.sdk_product.xml")
OEM_TYPES = ("Lcom/oplus/", "Lcom/oppo/", "Lcom/heytap/", "Lvendor/oplus/", "Lvendor/oppo/")


def archive_types(path):
    definitions = set()
    references = set()
    with ZipFile(path) as jar:
        for item in jar.namelist():
            if not re.fullmatch(r"classes(?:\d+)?\.dex", item):
                continue
            data = jar.read(item)
            if not data.startswith(b"dex\n") or data[40:44] != b"\x78\x56\x34\x12":
                raise ValueError(f"Unsupported DEX layout in {path.name}:{item}")
            strings, strings_at, types, types_at = struct.unpack_from("<IIII", data, 56)
            classes, classes_at = struct.unpack_from("<II", data, 96)
            if any(start + count * size > len(data) for start, count, size in (
                    (strings_at, strings, 4), (types_at, types, 4), (classes_at, classes, 32))):
                raise ValueError(f"DEX table outside file {path.name}:{item}")
            descriptors = []
            for i in range(types):
                string_index, = struct.unpack_from("<I", data, types_at + i * 4)
                if string_index >= strings:
                    raise ValueError("Invalid DEX descriptor name")
                start, = struct.unpack_from("<I", data, strings_at + string_index * 4)
                while data[start] & 128:
                    start += 1
                start += 1
                end = data.index(0, start)
                descriptors.append(data[start:end].decode("utf-8", errors="replace").lstrip("["))
            references.update(descriptors)
            for i in range(classes):
                type_index, = struct.unpack_from("<I", data, classes_at + i * 32)
                definitions.add(descriptors[type_index])
    return definitions, references


def verify_dependencies(donor_jars, installed_roots):
    jar_types = {str(path): archive_types(path) for path in donor_jars}
    definitions = set().union(*(result[0] for result in jar_types.values()))
    for folder in installed_roots:
        if folder.is_dir():
            for candidate in folder.glob("*.jar"):
                try:
                    definitions.update(archive_types(candidate)[0])
                except BadZipFile:
                    raise ValueError(f"Invalid baseline JAR: {candidate}")
    return {Path(path).name: sorted(type_ for type_ in types[1]
                                    if type_.startswith(OEM_TYPES) and type_ not in definitions)
            for path, types in jar_types.items()}


def verify_tree(before, candidate, payload, directories, m):
    old, after = (m["inventory"](item) for item in (before, candidate))
    if set(after) != set(old) | set(payload) | set(directories):
        raise ValueError("Product path inventory changed unexpectedly")
    left, right = (m["snapshot"](item) for item in (before, candidate))
    if left[:3] != right[:3] or left[4] != right[4] or left[8] != right[8]:
        raise ValueError("Product root ownership, mode, time or security labels changed")
    for name, path in old.items():
        other = after[name]
        a, b = m["snapshot"](path), m["snapshot"](other)
        if name in (Path("etc"), Path("etc/permissions")):
            # The parent inodes can move when their child list changes.
            a, b = (a[:3] + a[4:5] + a[6:], b[:3] + b[4:5] + b[6:])
        if a != b:
            raise ValueError(f"Existing Product metadata changed: {name}")
        if stat.S_ISREG(path.lstat().st_mode) and m["sha"](path) != m["sha"](other):
            raise ValueError(f"Existing Product file changed: {name}")
    for name, (source, value) in payload.items():
        current = after[name]
        if current.read_bytes() != value or m["attrs"](source) != m["attrs"](current):
            raise ValueError(f"Added Product file readback differs: {name}")
        a, b = source.lstat(), current.lstat()
        if (a.st_uid, a.st_gid, a.st_mode) != (b.st_uid, b.st_gid, b.st_mode):
            raise ValueError(f"Added Product file metadata differs: {name}")
    for name, source in directories.items():
        new = after[name]
        a, b = source.lstat(), new.lstat()
        if not new.is_dir() or m["attrs"](source) != m["attrs"](new) or (a.st_uid, a.st_gid, a.st_mode) != (b.st_uid, b.st_gid, b.st_mode):
            raise ValueError(f"Added Product directory metadata differs: {name}")
    return len(old)


def build(product, system, donor, tools, key, correction, output):
    m = runpy.run_path(str(HERE / "build-monster-manifest-root.py"))
    tar_entry = runpy.run_path(str(HERE.parent / "release-signing/build-engineering-property-trial.py"))["tar_entry"]
    if m["sha"](product) != PRODUCT_SHA or m["sha"](system) != SYSTEM_SHA:
        raise ValueError("The Product and System inputs must match the verified handset baseline")
    avb = tools / "avbtool"
    env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"]}
    info = subprocess.check_output([avb, "info_image", "--image", product], text=True)
    raw_bytes = int(re.search(r"^Original image size:\s+(\d+)", info, re.M)[1])
    salt = re.search(r"^\s+Salt:\s+([0-9a-f]+)", info, re.M)[1]
    output.mkdir()
    image = output / "product.img"
    with tempfile.TemporaryDirectory(prefix="p3s-product-compat-") as t, ExitStack() as mounts:
        tmp = Path(t)
        old = mounts.enter_context(m["mounted"](product, tmp / "baseline-product"))
        sys = mounts.enter_context(m["mounted"](system, tmp / "baseline-system"))
        oplus = mounts.enter_context(m["mounted"](donor / "aux-images/my_product.img", tmp / "donor-product"))
        system_ext = mounts.enter_context(m["mounted"](donor / "core-images/system_ext.img", tmp / "donor-system-ext"))
        base_xml = oplus / "product_overlay" / XML
        corrected = correction.read_bytes()
        if corrected != base_xml.read_bytes().replace(b"<? xml", b"<?xml", 1):
            raise ValueError("The candidate XML differs beyond the audited declaration correction")
        libraries = ElementTree.fromstring(corrected).findall("library")
        payload = {XML: (base_xml, corrected)}
        donor_jars = set()
        pending_system_paths = []
        for library in libraries:
            target = Path(library.attrib["file"])
            if target.is_relative_to("/product/framework"):
                relative = target.relative_to("/product")
                source = oplus / "product_overlay" / relative
                payload[relative] = (source, source.read_bytes())
            elif target.is_relative_to("/system/system_ext/framework"):
                source = system_ext / target.relative_to("/system/system_ext")
                source.stat()
                if not (sys / target.relative_to("/")).is_file():
                    pending_system_paths.append(str(target))
            else:
                raise ValueError(f"Unexpected donor library target: {target}")
            donor_jars.add(source)
        missing_types = verify_dependencies(donor_jars, (sys / "system/framework", sys / "system/system_ext/framework",
                                                        sys / "system_ext/framework", old / "framework"))
        new_dirs = {name: oplus / name for name in ROOTS}
        new_dirs[Path("framework")] = oplus / "product_overlay/framework"
        update = tmp / "product.tar"
        with tarfile.open(update, "x", format=tarfile.PAX_FORMAT) as archive:
            for name, source in ((Path("."), old), (Path("etc"), old / "etc"),
                                 (Path("etc/permissions"), old / "etc/permissions"), *new_dirs.items()):
                archive.addfile(tar_entry(source, str(name), m["attrs"]))
            for name, (source, value) in payload.items():
                archive.addfile(tar_entry(source, str(name), m["attrs"], value), BytesIO(value))
        with product.open("rb") as source, image.open("xb") as target:
            remaining = raw_bytes
            while remaining:
                chunk = source.read(min(remaining, 16 << 20))
                if not chunk:
                    raise ValueError("Product ended before its EROFS boundary")
                target.write(chunk)
                remaining -= len(chunk)
        subprocess.run([tools / "mkfs.erofs", "--incremental=data", "--tar=f", "-zlz4hc,9", image, update], check=True)
        m["restore_root_xattrs"](product, image, tools)
        m["restore_superblock"](product, image)
        with m["mounted"](image, tmp / "candidate") as candidate:
            paths = verify_tree(old, candidate, payload, new_dirs, m)
        print(f"Verified {paths} retained Product paths and {len(payload)} donor files", flush=True)
    partition_size = BASE_SIZE
    while int(subprocess.check_output([avb, "add_hashtree_footer", "--partition_size", str(partition_size),
                                       "--calc_max_image_size"], env=env)) < image.stat().st_size:
        partition_size += 512 << 10
    subprocess.run([avb, "add_hashtree_footer", "--image", image, "--partition_size", str(partition_size),
                    "--partition_name", "product", "--hash_algorithm", "sha256", "--algorithm", "SHA256_RSA4096",
                    "--key", key, "--salt", salt], env=env, check=True)
    subprocess.run([avb, "verify_image", "--image", image, "--key", key], env=env, check=True)
    result = {"scope": "Host-only Product compatibility prototype",
              "retained_product_paths_verified": paths, "added_product_files": [str(path) for path in payload],
              "added_mountpoint_directories": [str(path) for path in new_dirs], "partition_bytes": partition_size,
              "existing_product_extent_bytes": BASE_SIZE, "extra_partition_bytes": partition_size - BASE_SIZE,
              "candidate_sha256": m["sha"](image), "avb_verified": True, "missing_runtime_library_paths": pending_system_paths,
              "unresolved_oem_dex_types_against_selected_framework_jars": missing_types,
              "android_runtime_tested": False, "handset_write_attempted": False}
    (output / "product-validation.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({**result, "unresolved_oem_dex_types_against_selected_framework_jars":
                      {name: len(items) for name, items in missing_types.items()}}, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("product", "system", "donor", "tools", "key", "correction", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    build(args.product, args.system, args.donor, args.tools, args.key, args.correction, args.output)
