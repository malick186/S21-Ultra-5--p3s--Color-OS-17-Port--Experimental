#!/usr/bin/env python3
"""Owner-sign the exact System Ext codec boost default trial and its inverse."""

import argparse
import json
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
SIGNING = HERE.parent / "release-signing"


def build(updater_archive, original, staged, output):
    stage = runpy.run_path(str(SIGNING / "stage-rc9-codec-boost.py"))
    common = runpy.run_path(str(HERE / "package-rc9-launcher-unirender.py"))
    receipt = json.loads((staged / "system_ext-receipt.json").read_bytes())
    image_bytes, core_bytes = stage["IMAGE_BYTES"], stage["CORE_BYTES"]
    start, end = stage["EXTENT"][4:6]
    expected = {"model": "SM-G998B", "image_bytes": image_bytes, "source_sha256": stage["SOURCE_SHA"],
                "changed_library": stage["PATH"], "source_library_sha256": stage["SOURCE_LIB_SHA"],
                "library_sha256": stage["TARGET_LIB_SHA"], "library_file_byte_offset": stage["OFFSET"],
                "old_opcode": stage["ORIGINAL_INSTRUCTION"].hex(), "new_opcode": stage["DEFAULT_OFF"].hex(),
                "property": "ro.boostcodecallocate.enable", "property_default": False,
                "changed_filesystem_byte_range": [start, end], "erofs_metadata_identical": True,
                "erofs_check_passed": True, "standalone_hashtree_verified": True,
                "enforcing_policy_changed": False}
    if any(receipt.get(field) != value for field, value in expected.items()):
        raise ValueError("Expected the exact verified codec boost default trial receipt")

    def validate_delta(ranges, positions, block):
        if any(not (start <= low * block < high * block <= end or core_bytes <= low * block < high * block <= image_bytes)
               for low, high in ranges):
            raise ValueError("The System Ext transfer accesses sectors beyond the measured library and integrity extents")
        if not any(low * block < core_bytes for low, _ in ranges):
            raise ValueError("The System Ext transfer is missing the library correction")

    common["build_pair"](updater_archive, original, staged / "system_ext.img", output,
                         partition="system_ext", label="codec-boost-default",
                         mount_pattern="system_ext|system/system_ext|system_root/system/system_ext|tmp/system_ext",
                         expected_hashes=(expected["source_sha256"], receipt["system_ext_sha256"]),
                         image_bytes=image_bytes, validate_delta=validate_delta)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("updater-archive", "original", "staged", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    build(**vars(parser.parse_args()))
