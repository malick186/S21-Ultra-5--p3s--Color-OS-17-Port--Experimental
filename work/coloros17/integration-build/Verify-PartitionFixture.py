#!/usr/bin/env python3
"""Compare every host fixture file to the exact donor and staged changes."""

import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path, PurePosixPath
import runpy
import stat
import tarfile


def added_entries(archive):
    files = {}
    with tarfile.open(archive, "r:") as source:
        for member in source:
            path = PurePosixPath(member.name).as_posix()
            if member.isfile():
                with source.extractfile(member) as data:
                    details = [member.size, hashlib.file_digest(data, "sha256").hexdigest()]
                kind = stat.S_IFREG
            elif member.issym():
                details = [member.linkname]
                kind = stat.S_IFLNK
            else:
                raise ValueError(f"Unexpected supplement input format at {path}")
            time_ns = int(Decimal(member.pax_headers.get("mtime", str(member.mtime))) * 10**9)
            attrs = {
                name.removeprefix("SCHILY.xattr."): value.encode("utf-8", "surrogateescape").hex()
                for name, value in member.pax_headers.items()
                if name.startswith("SCHILY.xattr.")
            }
            files[path] = [kind | member.mode, member.uid, member.gid, time_ns, attrs, *details]
    return files


def verify(project, section, original, rebuilt):
    functions = runpy.run_path(project / "overlay-build/inspect-merge.py")
    census = functions["census"]
    original_data = census(original, True)
    rebuilt_data = census(rebuilt, True)
    expected = dict(original_data["entries"])
    changes = {}
    for entry in section["files"]:
        path = entry["target"]
        metadata = original_data["entries"][entry.get("metadata", path)][:5]
        payload = project / entry["source"]
        changes[path] = [*metadata, payload.stat().st_size, entry["sha256"]]
    if supplement := section.get("supplement_tar"):
        changes.update(added_entries(project / supplement["source"]))
    expected.update(changes)

    current = rebuilt_data["entries"]
    for path in sorted(expected.keys() | current.keys()):
        if expected.get(path) != current.get(path):
            raise ValueError(f"Readback differs at {path}\n{expected.get(path)!r}\n{current.get(path)!r}")
    if original_data["hardlink_sets"] != rebuilt_data["hardlink_sets"]:
        raise ValueError("Original donor hardlink paths differ from the rebuilt filesystem")
    return {
        "scope": "Host filesystem fixture. Device boot and package verification are separate.",
        "entries_verified": len(current),
        "unchanged_donor_entries": len(current) - len(changes),
        "planned_changes_verified": sorted(changes),
        "hardlink_sets_preserved": len(rebuilt_data["hardlink_sets"]),
        "checks": ["bytes", "symlinks", "UID and GID", "modes", "mtime", "all xattrs", "hardlinks"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("plan", type=Path)
    parser.add_argument("partition", choices=("system", "system_ext"))
    parser.add_argument("original", type=Path)
    parser.add_argument("rebuilt", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    data = json.loads(args.plan.read_text(encoding="utf-8-sig"))
    report = verify(args.project, data[args.partition], args.original, args.rebuilt)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f'{args.partition}: verified {report["entries_verified"]} entries and every planned path')


if __name__ == "__main__":
    main()
