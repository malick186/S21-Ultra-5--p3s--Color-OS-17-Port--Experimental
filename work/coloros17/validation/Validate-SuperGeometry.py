#!/usr/bin/env python3
"""Verify an exact p3s allocation with liblp metadata and discard the fixture."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile


DONOR = (
    "system", "system_ext", "product", "my_product", "my_stock", "my_heytap",
    "my_carrier", "my_region", "my_bigball", "my_engineering", "my_manifest",
)
TARGET = ("vendor", "odm")
SECTOR_BYTES = 512


def test_geometry(stock, donor, tools, replacement_sizes=None):
    layout = stock["logicalLayout"]
    device, = layout["block_devices"]
    group, = (entry for entry in layout["groups"] if entry["name"] == "group_basic")
    if stock["stockRestore"]["model"] != "SM-G998B" or device["name"] != "super":
        raise ValueError("The stock partition geometry is for a different device")
    donor_parts = {part["name"]: part for part in donor["partitions"] if part["name"] in DONOR}
    stock_parts = {part["name"]: part for part in stock["stockImages"] if part["name"] in TARGET}
    stock_sizes = {part["name"]: int(part["size"]) for part in layout["partitions"]}
    block_bytes = int(device["block_size"])
    sizes = {}
    for name in DONOR:
        part = donor_parts[name]
        if part["source_needed"]:
            raise ValueError(f"{name} needs source image blocks")
        sizes[name] = part["image_bytes"]
    for name in TARGET:
        sizes[name] = stock_parts[name]["bytes"]
        if sizes[name] != stock_sizes[name]:
            raise ValueError(f"{name} differs from the measured Samsung stock size")
    if replacement_sizes is not None:
        if replacement_sizes.keys() != sizes.keys():
            raise ValueError("Replacement sizes must cover the exact p3s logical partition set")
        sizes = replacement_sizes
    if any(type(size) is not int or size <= 0 or size % block_bytes for size in sizes.values()):
        raise ValueError("Every image must be a positive multiple of the device block size")

    capacity = int(group["maximum_size"])
    alignment = int(device["alignment"])
    metadata_size = 65536
    metadata_slots = 2
    with tempfile.TemporaryDirectory(prefix="p3s-liblp-check-") as temporary:
        fixture = Path(temporary) / "metadata-only.img"
        arguments = [
            "--metadata-size", str(metadata_size), "--metadata-slots", str(metadata_slots),
            "--device", f"super:{device['size']}:{alignment}:0",
            "--block-size", str(block_bytes), "--group", f"group_basic:{capacity}",
        ]
        for name, size in sizes.items():
            arguments.extend(("--partition", f"{name}:readonly:{size}:group_basic"))
        subprocess.run([str(tools / "lpmake"), *arguments, "--output", str(fixture)], check=True)
        if fixture.stat().st_size >= metadata_size:
            raise ValueError("Unexpected output larger than the metadata-only fixture")
        fixture_bytes = fixture.stat().st_size
        parsed = json.loads(subprocess.check_output([str(tools / "lpdump"), "--json", str(fixture)]))
        detailed = subprocess.check_output([str(tools / "lpdump"), str(fixture)], text=True)

    readback_sizes = {entry["name"]: int(entry["size"]) for entry in parsed["partitions"]
                      if entry["is_dynamic"] and entry["group_name"] == "group_basic"}
    if readback_sizes != sizes or len(parsed["partitions"]) != len(sizes):
        raise ValueError("liblp partition size, name or group readback differs from the request")
    if parsed["block_devices"] != [device] or parsed["groups"] != layout["groups"]:
        raise ValueError("liblp super block device or partition groups differ from stock")
    detail_lines = detailed.splitlines()
    required_lines = {
        f"Metadata max size: {metadata_size} bytes",
        f"Metadata slot count: {metadata_slots}",
        "Header flags: none",
    }
    if not required_lines.issubset(detail_lines) or detail_lines.count("  Attributes: readonly") != len(sizes):
        raise ValueError("Unexpected liblp slot count, flags or partition attributes")

    extents = {}
    prior_end = 0
    for start, end, name, count in re.findall(
        r"(?m)^super: (\d+) \.\. (\d+): (\w+) \((\d+) sectors\)$", detailed
    ):
        start, end, count = int(start), int(end), int(count)
        start_bytes = start * SECTOR_BYTES
        if (name in extents or start < prior_end or start_bytes % alignment
                or start == 0 or end - start != count or count * SECTOR_BYTES != sizes[name]):
            raise ValueError(f"Unexpected physical extent for {name}")
        extents[name] = {"start_sector": start, "end_sector_exclusive": end, "sector_count": count}
        prior_end = end
    physical_left = int(device["size"]) - prior_end * SECTOR_BYTES
    group_left = capacity - sum(sizes.values())
    if extents.keys() != sizes.keys() or min(physical_left, group_left) < 0:
        raise ValueError("liblp extents do not fit the measured geometry")

    return {
        "scope": "Offline metadata-only liblp fixture. It included no partition payloads.",
        "model": stock["stockRestore"]["model"],
        "p3s_stock": stock["stockRestore"]["stockBuild"],
        "coloros_donor": donor["version"],
        "fixture_bytes": fixture_bytes,
        "allocation_group_headroom_bytes": group_left,
        "physical_tail_bytes": physical_left,
        "partition_bytes": sizes,
        "extents": extents,
        "readback": parsed,
        "detailed_readback": detail_lines,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock_reference", type=Path)
    parser.add_argument("donor_manifest", type=Path)
    parser.add_argument("liblp_tool_directory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stock = json.loads(args.stock_reference.read_bytes())
    donor = json.loads(args.donor_manifest.read_bytes())
    result = test_geometry(stock, donor, args.liblp_tool_directory)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"liblp checked {len(result['partition_bytes'])} exact partition allocations. "
          f"Group headroom {result['allocation_group_headroom_bytes']:,} bytes.")


if __name__ == "__main__":
    main()
