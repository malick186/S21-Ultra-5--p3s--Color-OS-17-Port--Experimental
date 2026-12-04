#!/usr/bin/env python3
"""Label the RC9 Oplus API level as public, read-only build metadata."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile


HERE = Path(__file__).resolve().parent
SOURCE_SHA = "223677685a4e124330f168b5898243e2c3d0cb18843ab02960d91e8330671837"
PROPERTY_FILE_SHA = "1f2c1fed8a1f0246b38a4f49075ae2e0ad6107e1418da94dd9dda220e9e4567d"
PROPERTY_FILE = "/etc/selinux/system_ext_property_contexts"
PROPERTY = b"ro.build.version.oplus.api"
RULE = PROPERTY + b" u:object_r:build_prop:s0 exact int\n"
EXTENT = (1, 59_260, 88_045, 28_785, 369_369_088, 369_377_280, 8192)
MOUNTS = "system_ext|system/system_ext|system_root/system/system_ext|tmp/system_ext|mnt/system_ext"
COMPANIONS = {
    "system": "97cf25e9f2c6c64403607eba31bcf23eee67f93bc4ed868cdb4ba5f5ca34f81f",
    "vendor": "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545",
    "product": "e5e31bc8453603c0c5eff58c31098914df7b7def5f197954017abc294d16942f",
    "my_product": "c02fa167fb0d487130c1dab12b87d97c6ee9427bc27739d619e849c27c3f763e",
    "odm": "2b78b9a29f858bf54361b07a9c7e96d1e1fa6619b1091e826e72f7cbd82e3742",
}


def label_api_property(original):
    if sha256(original).hexdigest() != PROPERTY_FILE_SHA or PROPERTY in original:
        raise ValueError("Expected the exact System Ext property context without an API level label")
    prefix_end = EXTENT[1]
    tail = original[prefix_end:].splitlines(keepends=True)
    blanks_left = len(RULE)
    # The file must fit its existing EROFS extent. Only empty lines supply space.
    for index in reversed(range(len(tail))):
        if tail[index] == b"\n":
            tail[index] = b""
            blanks_left -= 1
            if not blanks_left:
                break
    if blanks_left:
        raise ValueError("Insufficient blank lines in the isolated property context extent")
    modified = original[:prefix_end] + b"".join(tail) + RULE
    original_lines = [line for line in original.splitlines() if line]
    modified_lines = [line for line in modified[:-len(RULE)].splitlines() if line]
    if len(modified) != len(original) or original_lines != modified_lines:
        raise ValueError("An unrelated property rule or comment would change")
    return modified


def build(source, updater, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory with an existing parent")
    tools = runpy.run_path(str(HERE / "stage-rc7-system.py"))
    integrity = runpy.run_path(str(HERE / "stage-rc9-codec-boost.py"))
    profile = runpy.run_path(str(HERE / "build-rc9-native-camera-profile.py"))
    common = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    replace = runpy.run_path(str(HERE / "stage-sdk-full-system.py"))["replace_cluster"]
    hashtree = runpy.run_path(str(HERE / "avb-components.py"))["make_hashtree_tail"]
    avb = runpy.run_path(str(tools["AVB"]))
    read, digest, erofs = (tools[key] for key in ("read", "hash_file", "EROFS"))
    image_bytes, core_bytes = integrity["IMAGE_BYTES"], integrity["CORE_BYTES"]
    if source.stat().st_size != image_bytes or digest(source) != SOURCE_SHA:
        raise ValueError("Expected the exact installed RC9 System Ext image")

    dump = erofs / "dump.erofs"
    path = f"--path={PROPERTY_FILE}"
    geometry = read(dump, "-e", path, source)
    extents = [tuple(map(int, item)) for item in tools["EXTENTS"].findall(geometry)]
    if len(extents) != 2 or extents[1] != EXTENT:
        raise ValueError("The System Ext property context file extents differ")
    original = read(dump, "--cat", path, source)
    modified = label_api_property(original)
    physical_start, physical_end = EXTENT[4:6]

    with tempfile.TemporaryDirectory(prefix="rc9-oplus-api-property-", dir=output.parent) as folder:
        staged = Path(folder) / "checked"
        staged.mkdir()
        image = staged / "system_ext.img"
        shutil.copyfile(source, image)
        replace(source, image, original, modified, EXTENT)
        if read(dump, "-e", path, image) != geometry or read(dump, "--cat", path, image) != modified:
            raise ValueError("Property context readback or EROFS metadata differs")
        with source.open("rb") as stream:
            stream.seek(core_bytes)
            original_tail = stream.read()
        revised_tail = integrity["integrity_tail"](avb, hashtree, image, original_tail)
        with image.open("r+b") as stream:
            stream.seek(core_bytes)
            stream.write(revised_tail)
        print("Validating EROFS and the standalone System Ext hashtree", flush=True)
        read(sys.executable, tools["AVB"], "verify_image", "--image", image)
        read(erofs / "fsck.erofs", "--extract", image)
        target_sha = digest(image)

        def validate_delta(ranges, _positions, block):
            if block != 4096 or not any(start * block < core_bytes for start, _ in ranges):
                raise ValueError("No System Ext filesystem update detected")
            if any(not (physical_start <= start * block < end * block <= physical_end
                        or core_bytes <= start * block < end * block <= image_bytes)
                   for start, end in ranges):
                raise ValueError("System Ext changes extend beyond the property file extent and integrity tail")

        common["build_pair"](
            updater, source, image, staged, partition="system_ext", label="oplus-api-property",
            mount_pattern=MOUNTS, expected_hashes=(SOURCE_SHA, target_sha), image_bytes=image_bytes,
            validate_delta=validate_delta, companion_hashes=COMPANIONS,
            guard_factory=lambda before, after: profile["guard"](
                before, after, image_bytes, COMPANIONS, partition="system_ext",
                mount_pattern=MOUNTS, description="RC9 Oplus API property",
            ),
            include_preflight=True, reproducible=True,
        )
        receipt = {
            "model": "SM-G998B", "only_write": "system_ext", "property_context": RULE.decode().strip(),
            "source_system_ext_sha256": SOURCE_SHA, "target_system_ext_sha256": target_sha,
            "required_companion_sha256": COMPANIONS, "compiled_selinux_policy_changed": False,
            "standalone_hashtree_verified": True, "erofs_check_passed": True,
        }
        (staged / "oplus-api-property-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)
        print(json.dumps(receipt, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("source", "updater", "output"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    build(**vars(parser.parse_args()))
