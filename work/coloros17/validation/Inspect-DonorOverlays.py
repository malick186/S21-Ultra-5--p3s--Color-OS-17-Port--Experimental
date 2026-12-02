#!/usr/bin/env python3
"""Resolve the original donor's nine overlay rows against its offline EROFS images."""

import argparse
from functools import lru_cache
import json
from pathlib import Path, PurePosixPath
import re
import subprocess


DIRECTORY = 2
PRESENT_PARTITIONS = {
    "product", "system_ext", "my_product", "my_stock", "my_region", "my_heytap",
    "my_engineering", "my_carrier", "my_bigball", "my_manifest",
}


def inspect_overlays(donor, erofs_tool):
    fstab = donor / "vendor-fstab-references" / "fstab.qcom"
    mount_rows = []
    for line in fstab.read_text(encoding="utf-8").splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) != 5 or fields[2] != "overlay":
            continue
        _, target, _, options, manager = fields
        lowers = next(option.removeprefix("lowerdir=") for option in options.split(",")
                      if option.startswith("lowerdir="))
        mount_rows.append((target, options, manager, lowers.split(":")))
    if len(mount_rows) != 9 or len({row[0] for row in mount_rows}) != len(mount_rows):
        raise ValueError("Unexpected donor overlay table")

    @lru_cache(maxsize=None)
    def children(image, path):
        result = subprocess.run(
            [str(erofs_tool), "--ls", f"--path={path}", str(image)],
            capture_output=True, text=True, encoding="utf-8", check=True,
        )
        entries = {}
        for line in result.stdout.splitlines():
            match = re.fullmatch(r"\s*\d+\s+(\d+)\s+(.+)", line)
            if match and match[2] not in {".", ".."}:
                entries[match[2]] = int(match[1])
        if "NID TYPE  FILENAME" not in result.stdout:
            raise ValueError(f"No EROFS directory listing for {image.name}:{path}")
        return entries

    def read_layer(layer):
        _, partition, *parts = PurePosixPath(layer).parts
        if partition not in PRESENT_PARTITIONS:
            if partition != "my_preload":
                raise ValueError(f"No source partition for {layer}")
            return "omitted-by-ota", {}
        group = "aux-images" if partition.startswith("my_") else "core-images"
        image = donor / group / f"{partition}.img"
        if not image.is_file():
            return "image-pending", {}
        current = PurePosixPath("/")
        for part in parts:
            kind = children(image, current).get(part)
            if kind is None:
                return "directory-absent", {}
            if kind != DIRECTORY:
                return "path-is-not-a-directory", {}
            current /= part
        return "directory-present", children(image, current)

    report = []
    for target, options, manager, lowers in mount_rows:
        layers = []
        sources = {}
        for layer in lowers:
            status, entries = read_layer(layer)
            layers.append({"path": layer, "status": status, "entries": len(entries)})
            for name, kind in entries.items():
                sources.setdefault(name, []).append({"layer": layer, "type": kind})
        collisions = [{"name": name, "higher_precedence_first": entries}
                      for name, entries in sorted(sources.items()) if len(entries) > 1]
        report.append({
            "target": target,
            "uses_userxattr": "userxattr" in options.split(","),
            "removes_missing_layers": "overlayfs_remove_missing_lowerdir" in manager.split(","),
            "layers_high_to_low": layers,
            "immediate_child_collisions": collisions,
        })
    return {
        "complete": all(layer["status"] != "image-pending" for row in report
                        for layer in row["layers_high_to_low"]),
        "scope": "Read-only source directory and immediate-child checks. "
                 "Recursive overlay semantics and metadata preservation require separate validation.",
        "rows": report,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("donor", type=Path)
    parser.add_argument("dump_erofs", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args()
    report = inspect_overlays(args.donor, args.dump_erofs)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for row in report["rows"]:
        present = sum(layer["status"] == "directory-present" for layer in row["layers_high_to_low"])
        print(f'{row["target"]} {present} present directory layers, '
              f'{len(row["immediate_child_collisions"])} immediate name collisions')
    if args.require_complete and not report["complete"]:
        parser.exit(1, "An overlay source image is pending.\n")


if __name__ == "__main__":
    main()
