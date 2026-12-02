#!/usr/bin/env python3
"""Stream a verified donor tar and a small explicit change plan into mkfs.erofs."""

import argparse
import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile


def path_name(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"Unexpected archive path {name!r}")
    return path.as_posix()


def tar_entry(source, path, file):
    if not source.isfile() or "SCHILY.xattr.security.selinux" not in source.pax_headers:
        raise ValueError(f"No original labeled regular-file metadata for {path}")
    entry = copy.copy(source)
    entry.name = path
    entry.size = file.stat().st_size
    entry.pax_headers = {
        key: value for key, value in source.pax_headers.items()
        if key not in {"path", "linkpath", "size"}
    }
    return entry


def sha256(path):
    with path.open("rb") as content:
        return hashlib.file_digest(content, "sha256").hexdigest()


def compose(section, project, input_stream, output_stream):
    files = section["files"]
    expected = {path_name(entry["target"]): entry for entry in files}
    replacements = {target for target, entry in expected.items() if entry["replace"]}
    templates = {path_name(entry.get("metadata", target)) for target, entry in expected.items()}
    metadata = {}
    seen = set()

    for entry in files:
        if sha256(project / entry["source"]) != entry["sha256"]:
            raise ValueError(f"Input digest mismatch for {entry['source']}")

    with tarfile.open(fileobj=input_stream, mode="r|") as source:
        with tarfile.open(fileobj=output_stream, mode="w|", format=tarfile.PAX_FORMAT) as out:
            for member in source:
                path = path_name(member.name)
                if path in seen:
                    raise ValueError(f"Duplicate original archive path {path}")
                seen.add(path)
                if path in templates:
                    metadata[path] = member
                if path not in replacements:
                    out.addfile(member, source.extractfile(member) if member.isfile() else None)

            for target, entry in expected.items():
                if (target in seen) != entry["replace"]:
                    raise ValueError(f"Unexpected original presence for {target}")
                file = project / entry["source"]
                new_entry = tar_entry(metadata[path_name(entry.get("metadata", target))], target, file)
                with file.open("rb") as content:
                    out.addfile(new_entry, content)
                seen.add(target)

            supplement = section.get("supplement_tar")
            if supplement:
                archive = project / supplement["source"]
                if sha256(archive) != supplement["sha256"]:
                    raise ValueError("ARM32 supplement digest mismatch")
                with tarfile.open(archive, "r:") as additions:
                    for entry in additions:
                        path = path_name(entry.name)
                        if path in seen or not (entry.isfile() or entry.issym()):
                            raise ValueError(f"Unsafe or duplicate ARM32 supplement entry {path}")
                        out.addfile(entry, additions.extractfile(entry) if entry.isfile() else None)
                        seen.add(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("plan", type=Path)
    parser.add_argument("partition", choices=("system", "system_ext"))
    args = parser.parse_args()
    plan = json.loads(args.plan.read_text(encoding="utf-8-sig"))
    compose(plan[args.partition], args.project, sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    main()
